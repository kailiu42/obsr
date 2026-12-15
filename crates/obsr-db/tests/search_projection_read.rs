#![cfg(feature = "testing")]

use obsr_db::publish::{PgPublishedRepos, PublishInputs, PublishedRepoRepository};
use obsr_db::search::projection::{
    PgSearchProjection, ProjectionError, ProjectionWrite, PublishedVersion, SourceChannel,
    SourceChannelBinary, SourceFacts, SourceVersion,
};
use obsr_db::search::query::{Details, PgSearch};
use obsr_db::source::projects::ProjectViewer;
use obsr_db::testing::TestDb;
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::{Prp, Rev};
use sqlx::{PgConnection, PgPool};

const TREE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Catalog {
    project_id: i64,
    package_id: i64,
    repository_id: i64,
    src_shard_id: i64,
    repo_shard_id: i64,
}

async fn fixture() -> TestDb {
    let db = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('src', 'sources', 'http://src.test', 'https://src.test'),
                ('repo', 'primary', 'http://primary.test', 'https://primary.test'),
                ('repo', 'secondary', 'http://secondary.test', 'https://secondary.test')",
    )
    .execute(db.db().pool())
    .await
    .expect("register distinct source and repository shards");
    db
}

async fn catalog(pool: &PgPool, name: &str, repo_shard: &str) -> Catalog {
    let (project_id, package_id, repository_id, src_shard_id, repo_shard_id) = sqlx::query_as(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT $1, s.id, r.id FROM storage_shards s, storage_shards r
             WHERE s.kind = 'src' AND s.name = 'sources' AND r.kind = 'repo' AND r.name = $2
             RETURNING id, src_shard_id, repo_shard_id
         ), package AS (
             INSERT INTO packages (project_id, name) SELECT id, 'producer' FROM project
             RETURNING id
         ), repository AS (
             INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project
             RETURNING id
         )
         SELECT project.id, package.id, repository.id, src_shard_id, repo_shard_id
         FROM project, package, repository",
    )
    .bind(name)
    .bind(repo_shard)
    .fetch_one(pool)
    .await
    .expect("create a project with a headless package and a zero-architecture repository");
    Catalog {
        project_id,
        package_id,
        repository_id,
        src_shard_id,
        repo_shard_id,
    }
}

async fn archive_project(conn: &mut PgConnection, project_id: i64) {
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE id = $1")
        .bind(project_id)
        .execute(conn)
        .await
        .expect("archive project without removing its catalog rows");
}

async fn revision(conn: &mut PgConnection, package_id: i64, rev: i64) -> SourceVersion {
    sqlx::query(
        "INSERT INTO source_trees (package_id, srcmd5) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(package_id)
    .bind(TREE)
    .execute(&mut *conn)
    .await
    .expect("register reusable source tree");
    let revision_id = sqlx::query_scalar(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login)
         VALUES ($1, $2, $3, 'builder') RETURNING id",
    )
    .bind(package_id)
    .bind(rev)
    .bind(TREE)
    .fetch_one(conn)
    .await
    .expect("create source revision");
    SourceVersion {
        package_id,
        revision_id,
    }
}

async fn serve_without_projection(
    pool: &PgPool,
    repository_id: i64,
    inputs: PublishInputs,
) -> PublishedVersion<'static> {
    let mut tx = pool.begin().await.expect("begin legacy publication");
    let generation = PgPublishedRepos
        .begin(&mut tx, repository_id)
        .await
        .expect("claim initial publication");
    let snapshot = "initial";
    let generation = PgPublishedRepos
        .switch_snapshot(&mut tx, repository_id, generation, snapshot, &inputs, true)
        .await
        .expect("serve a legacy empty snapshot with no projection marker");
    tx.commit().await.expect("commit legacy publication");
    PublishedVersion {
        repository_id,
        generation,
        snapshot,
    }
}

async fn assert_published(
    conn: &mut PgConnection,
    version: PublishedVersion<'_>,
    expected: Option<(i64, bool)>,
) {
    let target = PgSearchProjection
        .published_target(conn, version)
        .await
        .expect("look up served snapshot")
        .map(|target| (target.repo_shard_id, target.complete));
    assert_eq!(target, expected, "publication capture {version:?}");
}

#[tokio::test]
async fn repository_resolution_uses_live_zero_arch_catalog_ids() {
    let db = fixture().await;
    let pool = db.db().pool();
    let origin = catalog(pool, "Origin", "primary").await;
    let other = catalog(pool, "Other", "secondary").await;
    let served = serve_without_projection(pool, origin.repository_id, PublishInputs::new()).await;
    let key: Prp = "Origin/standard".parse().expect("valid repository key");
    let other_key: Prp = "Other/standard".parse().expect("valid repository key");
    let mut conn = pool.acquire().await.expect("catalog reader");

    for (key, row) in [(&key, &origin), (&other_key, &other)] {
        assert_eq!(
            PgSearchProjection
                .repository_id(&mut conn, key)
                .await
                .expect("resolve live repository"),
            Some(row.repository_id),
            "resolve {key} without configured architectures"
        );
        assert_eq!(
            PgSearchProjection
                .repo_shard(&mut conn, row.repository_id)
                .await
                .expect("read live repository shard"),
            Some(row.repo_shard_id),
            "route {key} to its own repository shard"
        );
    }

    archive_project(&mut conn, origin.project_id).await;
    assert_eq!(
        PgSearchProjection
            .repository_id(&mut conn, &key)
            .await
            .expect("resolve archived repository name"),
        None
    );
    assert!(
        PgSearchProjection
            .source_target(&mut conn, origin.package_id)
            .await
            .expect("look up package in archived project")
            .is_none()
    );
    assert_published(&mut conn, served, None).await;

    let replacement = catalog(pool, "Origin", "secondary").await;
    assert_ne!(origin.repository_id, replacement.repository_id);
    assert_eq!(
        PgSearchProjection
            .repository_id(&mut conn, &key)
            .await
            .expect("resolve repository after project recreation"),
        Some(replacement.repository_id)
    );
    assert_eq!(
        PgSearchProjection
            .repo_shard(&mut conn, replacement.repository_id)
            .await
            .expect("read replacement repository shard"),
        Some(other.repo_shard_id)
    );
    assert_eq!(
        PgSearchProjection
            .repo_shard(&mut conn, origin.repository_id)
            .await
            .expect("look up archived repository ID"),
        None,
        "stable ids must never resolve to a same-name replacement"
    );
    assert_published(&mut conn, served, None).await;

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(replacement.repository_id)
        .execute(&mut *conn)
        .await
        .expect("delete the replacement repository");
    assert_eq!(
        PgSearchProjection
            .repository_id(&mut conn, &key)
            .await
            .expect("look up removed repository name"),
        None
    );
    let recreated_id: i64 = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'standard') RETURNING id",
    )
    .bind(replacement.project_id)
    .fetch_one(&mut *conn)
    .await
    .expect("recreate repository within the same project");
    assert_eq!(
        PgSearchProjection
            .repository_id(&mut conn, &key)
            .await
            .expect("resolve recreated repository"),
        Some(recreated_id)
    );
    assert_eq!(
        PgSearchProjection
            .repo_shard(&mut conn, replacement.repository_id)
            .await
            .expect("look up removed repository by old ID"),
        None
    );
    drop(conn);
    db.close().await;
}

async fn assert_head(conn: &mut PgConnection, source: SourceVersion, rev: u64, complete: bool) {
    let head = PgSearchProjection
        .source_target(conn, source.package_id)
        .await
        .expect("look up source target")
        .expect("package is live")
        .head
        .expect("package has a revision");
    assert_eq!(
        (
            head.revision_id,
            head.rev,
            head.srcmd5.as_str(),
            head.complete
        ),
        (source.revision_id, Rev::new(rev), TREE, complete)
    );
}

#[tokio::test]
async fn source_lookup_reports_only_the_current_revision_batch() {
    let db = fixture().await;
    let pool = db.db().pool();
    let row = catalog(pool, "Origin", "primary").await;
    let mut conn = pool.acquire().await.expect("source reader");
    let source = PgSearchProjection
        .source_target(&mut conn, row.package_id)
        .await
        .expect("look up package before its first revision")
        .expect("live package without HEAD is a target");
    assert_eq!(
        (source.package_id, source.project_id, source.src_shard_id),
        (row.package_id, row.project_id, row.src_shard_id)
    );
    assert_eq!(
        (source.project.as_str(), source.package.as_str()),
        ("Origin", "producer")
    );
    assert!(
        source.head.is_none(),
        "never invent a revision for a headless package"
    );

    let first = revision(&mut conn, row.package_id, 1).await;
    assert_head(&mut conn, first, 1, false).await;
    let mut tx = pool.begin().await.expect("begin source backfill");
    assert_eq!(
        PgSearchProjection
            .record_source(&mut tx, first, SourceFacts::default())
            .await
            .expect("record empty source batch"),
        ProjectionWrite::Recorded
    );
    tx.commit()
        .await
        .expect("commit complete empty source batch");
    assert_head(&mut conn, first, 1, true).await;

    let next = revision(&mut conn, row.package_id, 2).await;
    assert_head(&mut conn, next, 2, false).await;
    let mut tx = pool.begin().await.expect("retry stale source backfill");
    assert!(matches!(
        PgSearchProjection
            .record_source(&mut tx, first, SourceFacts::default())
            .await,
        Err(ProjectionError::Stale)
    ));
    tx.rollback().await.expect("end stale source backfill");

    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(row.package_id)
        .execute(&mut *conn)
        .await
        .expect("soft-delete the package with a head");
    assert!(
        PgSearchProjection
            .source_target(&mut conn, row.package_id)
            .await
            .expect("look up deleted package")
            .is_none()
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn published_lookup_tracks_served_generation_pointer_and_completeness() {
    let db = fixture().await;
    let pool = db.db().pool();
    let row = catalog(pool, "Origin", "secondary").await;
    let mut conn = pool.acquire().await.expect("publication reader");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         VALUES ($1, 'x86_64', 0)",
    )
    .bind(row.repository_id)
    .execute(&mut *conn)
    .await
    .expect("configure the sole architecture before publishing");
    let arch = "x86_64".parse().expect("valid architecture");
    let served =
        serve_without_projection(pool, row.repository_id, PublishInputs::from([(arch, 0)])).await;
    assert_published(&mut conn, served, Some((row.repo_shard_id, false))).await;

    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1")
        .bind(row.repository_id)
        .execute(&mut *conn)
        .await
        .expect("remove the last architecture without withdrawing the snapshot");
    assert_published(&mut conn, served, Some((row.repo_shard_id, false))).await;
    let mut tx = pool
        .begin()
        .await
        .expect("begin backfill of served snapshot");
    assert_eq!(
        PgSearchProjection
            .backfill_published(&mut tx, served, &[])
            .await
            .expect("record empty snapshot batch"),
        ProjectionWrite::Recorded
    );
    tx.commit()
        .await
        .expect("commit complete empty publication batch");
    let complete = Some((row.repo_shard_id, true));
    assert_published(&mut conn, served, complete).await;

    let mut tx = pool.begin().await.expect("begin staging next publication");
    let generation = PgPublishedRepos
        .begin(&mut tx, row.repository_id)
        .await
        .expect("claim the next publication");
    let publishing = PublishedVersion {
        generation,
        ..served
    };
    let staged = PublishedVersion {
        snapshot: "next",
        ..publishing
    };
    PgSearchProjection
        .stage_published(&mut tx, staged, &[])
        .await
        .expect("stage empty next snapshot batch");
    tx.commit()
        .await
        .expect("stage complete batch without changing the served pointer");

    assert_published(&mut conn, publishing, complete).await;
    assert_published(&mut conn, served, None).await;
    assert_published(&mut conn, staged, None).await;
    let mut tx = pool.begin().await.expect("begin publication failure");
    for stale in [served, staged] {
        assert!(
            matches!(
                PgSearchProjection
                    .backfill_published(&mut tx, stale, &[])
                    .await,
                Err(ProjectionError::Stale)
            ),
            "CAS must reject {stale:?} even though its batch already exists"
        );
    }
    let generation = PgPublishedRepos
        .mark_failed(
            &mut tx,
            row.repository_id,
            publishing.generation,
            "test failure",
        )
        .await
        .expect("record failure without withdrawing the old snapshot");
    tx.commit().await.expect("commit publication failure");
    let failed = PublishedVersion {
        generation,
        ..served
    };
    assert_published(&mut conn, failed, complete).await;

    let mut tx = pool.begin().await.expect("begin full withdrawal");
    let generation = PgPublishedRepos
        .unpublish(&mut tx, row.repository_id, failed.generation)
        .await
        .expect("withdraw served snapshot");
    tx.commit().await.expect("commit withdrawal");
    assert_published(
        &mut conn,
        PublishedVersion {
            generation,
            ..served
        },
        None,
    )
    .await;
    drop(conn);
    db.close().await;
}

async fn assert_catalog_visible(
    conn: &mut PgConnection,
    key: &Prp,
    row: &Catalog,
    served: PublishedVersion<'_>,
    visible: bool,
) {
    assert_eq!(
        PgSearchProjection
            .repository_id(conn, key)
            .await
            .expect("resolve repository by name"),
        visible.then_some(row.repository_id)
    );
    assert_eq!(
        PgSearchProjection
            .repo_shard(conn, row.repository_id)
            .await
            .expect("route repository"),
        visible.then_some(row.repo_shard_id)
    );
    assert_eq!(
        PgSearchProjection
            .source_target(conn, row.package_id)
            .await
            .expect("resolve source")
            .map(|target| target.package_id),
        visible.then_some(row.package_id)
    );
    assert_published(conn, served, visible.then_some((row.repo_shard_id, false))).await;
}

#[tokio::test]
async fn projection_lookups_use_caller_transaction_without_waiting_for_project_lock() {
    let db = fixture().await;
    let pool = db.db().pool();
    let row = catalog(pool, "Origin", "primary").await;
    let key: Prp = "Origin/standard".parse().expect("valid repository key");
    let served = serve_without_projection(pool, row.repository_id, PublishInputs::new()).await;

    let mut writer = pool.begin().await.expect("begin uncommitted archive");
    sqlx::query("SELECT id FROM projects WHERE id = $1 FOR UPDATE")
        .bind(row.project_id)
        .fetch_one(&mut *writer)
        .await
        .expect("take a project row lock that conflicts with any locking lookup");
    archive_project(&mut writer, row.project_id).await;
    assert_catalog_visible(&mut writer, &key, &row, served, false).await;

    let mut observer = pool
        .begin()
        .await
        .expect("begin independent read transaction");
    sqlx::query("SET LOCAL statement_timeout = '1s'")
        .execute(&mut *observer)
        .await
        .expect("bound reads while the writer holds the lock");
    assert_catalog_visible(&mut observer, &key, &row, served, true).await;
    writer
        .rollback()
        .await
        .expect("roll back the uncommitted archive");
    assert_catalog_visible(&mut observer, &key, &row, served, true).await;
    observer
        .commit()
        .await
        .expect("finish independent read transaction");
    db.close().await;
}

#[tokio::test]
async fn channel_search_hides_private_zero_arch_destinations_before_counting() {
    let db = fixture().await;
    let pool = db.db().pool();
    let origin = catalog(pool, "Origin", "primary").await;
    let private = catalog(pool, "Private", "secondary").await;
    sqlx::query(
        "INSERT INTO flags (project_id, kind, state, position) VALUES ($1, 'access', 'disable', 0)",
    )
    .bind(private.project_id)
    .execute(pool)
    .await
    .expect("hide the destination project");
    let reader_id = sqlx::query_scalar(
        "WITH reader AS (INSERT INTO users (login) VALUES ('reader') RETURNING id)
         INSERT INTO role_assignments (project_id, user_id, role)
         SELECT $1, id, 'reader' FROM reader RETURNING user_id",
    )
    .bind(private.project_id)
    .fetch_one(pool)
    .await
    .expect("grant reader access to the private project");

    let mut tx = pool.begin().await.expect("begin _channel source commit");
    let source = revision(&mut tx, origin.package_id, 1).await;
    let destination = PgSearchProjection
        .repository_id(
            &mut tx,
            &"Private/standard".parse().expect("valid repository key"),
        )
        .await
        .expect("resolve the private repository for an internal projection")
        .expect("private repository has a live ID");
    let channels = [SourceChannel { name: "updates" }];
    let binaries = [
        SourceChannelBinary {
            channel_name: "updates",
            name: "public-target",
            arch: None,
            destination_package_id: None,
            destination_repository_id: Some(origin.repository_id),
        },
        SourceChannelBinary {
            channel_name: "updates",
            name: "private-target",
            arch: None,
            destination_package_id: None,
            destination_repository_id: Some(destination),
        },
    ];
    PgSearchProjection
        .record_source(
            &mut tx,
            source,
            SourceFacts {
                channels: &channels,
                channel_binaries: &binaries,
                ..SourceFacts::default()
            },
        )
        .await
        .expect("record references to both zero-architecture destinations");
    tx.commit().await.expect("commit _channel projection");

    let mut conn = pool.acquire().await.expect("channel search connection");
    let public = ("public-target", "Origin");
    let private = ("private-target", "Private");
    for (viewer, count, expected) in [
        (ProjectViewer::Anonymous, 1, [public].as_slice()),
        (
            ProjectViewer::User { user_id: reader_id },
            2,
            [private, public].as_slice(),
        ),
    ] {
        let result = PgSearch::search(
            &mut conn,
            viewer,
            Resource::ChannelBinary,
            &Predicate::All,
            Page::default(),
        )
        .await
        .expect("search visible channel binaries");
        assert_eq!(result.matches, count, "channel count for {viewer:?}");
        let rows: Vec<_> = result
            .rows
            .iter()
            .map(|row| {
                let Details::ChannelBinary {
                    destination_project,
                    destination_repository,
                    ..
                } = &row.details
                else {
                    panic!("unexpected channel result: {:?}", row.details);
                };
                assert_eq!(row.project.as_deref(), Some("Origin"));
                assert_eq!(destination_repository.as_deref(), Some("standard"));
                (
                    row.name.as_str(),
                    destination_project.as_deref().expect("visible destination"),
                )
            })
            .collect();
        assert_eq!(rows, expected, "channel rows for {viewer:?}");
    }
    drop(conn);
    db.close().await;
}
