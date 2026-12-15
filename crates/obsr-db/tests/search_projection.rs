#![cfg(feature = "testing")]

use obsr_db::advisory;
use obsr_db::build::Target;
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishInputs,
    PublishWithdrawalRepository, PublishedRepoRepository,
};
use obsr_db::search::projection::{
    PgSearchProjection, ProjectionError, ProjectionWrite, PublishedBinary, PublishedEntry,
    PublishedMetadata, PublishedVersion, SourceChannel, SourceChannelBinary, SourceFacts,
    SourceIssue, SourceVersion,
};
use obsr_db::source::revisions::{NewRevision, PgSources, SourceRepository};
use obsr_db::testing::TestDb;
use obsr_model::types::Rev;
use sqlx::{PgConnection, PgPool, PgTransaction};

struct Ids {
    package: i64,
    alternate_package: i64,
    repository: i64,
    path_repository: i64,
}

async fn fixture(pool: &PgPool) -> Ids {
    let (package, alternate_package, repository, path_repository) = sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), package AS (
             INSERT INTO packages (project_id, name)
             SELECT id, name FROM project CROSS JOIN (VALUES ('producer'), ('alternate')) AS n(name)
             RETURNING id, name
         ), repository AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, name FROM project CROSS JOIN (VALUES ('standard'), ('base')) AS n(name)
             RETURNING id, name
         )
         SELECT
             (SELECT id FROM package WHERE name = 'producer'),
             (SELECT id FROM package WHERE name = 'alternate'),
             (SELECT id FROM repository WHERE name = 'standard'),
             (SELECT id FROM repository WHERE name = 'base')",
    )
    .fetch_one(pool)
    .await
    .expect("create source and publication fixture");
    Ids {
        package,
        alternate_package,
        repository,
        path_repository,
    }
}

async fn revision(tx: &mut PgTransaction<'_>, package_id: i64, rev: u64) -> SourceVersion {
    let tree = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        .parse()
        .expect("valid test source tree checksum");
    PgSources
        .put_tree(tx, package_id, &tree, &[])
        .await
        .expect("register source tree");
    let row = PgSources
        .insert_revision(
            tx,
            package_id,
            NewRevision {
                rev: Rev::new(rev),
                vrev: None,
                srcmd5: &tree,
                version: None,
                user_login: &"builder".parse().expect("valid committer name"),
                comment: None,
                request_id: None,
            },
            Some(Rev::new(rev - 1)),
        )
        .await
        .expect("commit source revision");
    SourceVersion {
        package_id,
        revision_id: row.id,
    }
}

#[tokio::test]
async fn source_facts_follow_live_head_and_reject_malformed_or_stale_batches() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let ids = fixture(pool).await;
    let mut tx = pool.begin().await.expect("begin source commit");
    let head = revision(&mut tx, ids.package, 1).await;
    let other = revision(&mut tx, ids.alternate_package, 1).await;
    let issues = [
        SourceIssue {
            tracker: "bugs",
            name: "52",
        },
        SourceIssue {
            tracker: "security",
            name: "52",
        },
    ];
    let channels = [SourceChannel { name: "updates" }];
    let binaries = [SourceChannelBinary {
        channel_name: "updates",
        name: "example",
        arch: Some("x86_64"),
        destination_package_id: Some(ids.alternate_package),
        destination_repository_id: Some(ids.path_repository),
    }];
    let facts = SourceFacts {
        issues: &issues,
        channels: &channels,
        channel_binaries: &binaries,
    };
    assert!(matches!(
        PgSearchProjection
            .record_source(
                &mut tx,
                SourceVersion {
                    revision_id: other.revision_id,
                    ..head
                },
                facts
            )
            .await,
        Err(ProjectionError::Stale)
    ));
    assert_eq!(
        PgSearchProjection
            .record_source(&mut tx, head, facts)
            .await
            .expect("record all source facts alongside the commit"),
        ProjectionWrite::Recorded
    );
    tx.commit().await.expect("commit revision and projection");

    let projected_issues: Vec<(String, String)> =
        sqlx::query_as("SELECT tracker, name FROM current_source_search_issues ORDER BY tracker")
            .fetch_all(pool)
            .await
            .expect("read issue references at HEAD");
    assert_eq!(
        projected_issues,
        [
            (String::from("bugs"), String::from("52")),
            (String::from("security"), String::from("52")),
        ]
    );
    let channel: (String, String, Option<String>, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT c.name, b.name, b.arch, b.destination_package_id, b.destination_repository_id
         FROM current_source_search_channels c
         JOIN current_source_search_channel_binaries b
           ON (c.package_id, c.revision_id, c.name) = (b.package_id, b.revision_id, b.channel_name)",
    )
    .fetch_one(pool)
    .await
    .expect("read a channel and its scoped binary reference");
    assert_eq!(
        channel,
        (
            "updates".into(),
            "example".into(),
            Some("x86_64".into()),
            Some(ids.alternate_package),
            Some(ids.path_repository),
        )
    );

    let mut tx = pool.begin().await.expect("begin wrong channel backfill");
    assert!(matches!(
        PgSearchProjection
            .record_source(
                &mut tx,
                other,
                SourceFacts {
                    channels: &[],
                    ..facts
                }
            )
            .await,
        Err(ProjectionError::Database(error))
            if error.as_database_error().is_some_and(|e| e.is_foreign_key_violation())
    ));
    tx.rollback().await.expect("discard rejected batch");

    let mut tx = pool.begin().await.expect("begin next source commit");
    let next = revision(&mut tx, ids.package, 2).await;
    tx.commit().await.expect("commit next revision");
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM current_source_search_issues)
             OR EXISTS (SELECT 1 FROM current_source_search_channels)
             OR EXISTS (SELECT 1 FROM current_source_search_channel_binaries)",
    )
    .fetch_one(pool)
    .await
    .expect("check facts with unprojected HEAD");
    assert!(
        !current,
        "the same source tree at a new rev must not expose the old batch"
    );

    let mut tx = pool.begin().await.expect("begin HEAD backfill");
    assert!(matches!(
        PgSearchProjection.record_source(&mut tx, head, facts).await,
        Err(ProjectionError::Stale)
    ));
    assert_eq!(
        PgSearchProjection
            .record_source(&mut tx, next, SourceFacts::default())
            .await
            .expect("record complete empty HEAD"),
        ProjectionWrite::Recorded
    );
    assert_eq!(
        PgSearchProjection
            .record_source(&mut tx, other, facts)
            .await
            .expect("rejected batch left no marker"),
        ProjectionWrite::Recorded
    );
    tx.commit().await.expect("commit source backfill");

    let mut tx = pool.begin().await.expect("replay completed empty backfill");
    assert_eq!(
        PgSearchProjection
            .record_source(&mut tx, next, facts)
            .await
            .expect("retry same immutable HEAD"),
        ProjectionWrite::AlreadyComplete
    );
    tx.commit().await.expect("commit source retry");
    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(ids.alternate_package)
        .execute(pool)
        .await
        .expect("soft delete the last package with projected entries");
    let current_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM current_source_search_issues")
            .fetch_one(pool)
            .await
            .expect("check facts after package deletion");
    assert_eq!(current_count, 0);
    let mut tx = pool.begin().await.expect("begin deleted package replay");
    assert!(matches!(
        PgSearchProjection
            .record_source(&mut tx, other, facts)
            .await,
        Err(ProjectionError::Stale)
    ));
    tx.rollback().await.expect("finish rejected replay");
    db.close().await;
}

async fn begin_publication<'a>(
    pool: &PgPool,
    repository_id: i64,
    snapshot: &'a str,
) -> PublishedVersion<'a> {
    let mut tx = pool.begin().await.expect("begin publication operation");
    let generation = PgPublishedRepos
        .begin(&mut tx, repository_id)
        .await
        .expect("claim publication generation");
    tx.commit().await.expect("commit claim");
    PublishedVersion {
        repository_id,
        generation,
        snapshot,
    }
}

async fn switch(
    tx: &mut PgTransaction<'_>,
    version: PublishedVersion<'_>,
    inputs: &PublishInputs,
    served_empty: bool,
) -> i64 {
    PgSearchProjection
        .require_published_complete(tx, version)
        .await
        .expect("require complete projection before switch");
    PgPublishedRepos
        .switch_snapshot(
            tx,
            version.repository_id,
            version.generation,
            version.snapshot,
            inputs,
            served_empty,
        )
        .await
        .expect("switch served publication")
}

async fn current_publication(conn: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws(':', kind, name, version)
         FROM current_published_search_entries
         ORDER BY kind, version_sort_key DESC NULLS LAST, name",
    )
    .fetch_all(conn)
    .await
    .expect("read current publication in version order")
}

#[tokio::test]
async fn staged_projection_follows_switch_rollback_and_withdrawal() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let ids = fixture(pool).await;
    let arch = "x86_64".parse().expect("valid architecture");
    let inputs = PublishInputs::from([(arch, 0)]);
    let old = begin_publication(pool, ids.repository, "initial").await;
    let binary = PublishedBinary {
        arch: "x86_64",
        filename: "x86_64/example-2-1.rpm",
        name: "example",
        version: "2",
        versrel: "2-1",
        version_sort_key: &[2],
        package_id: ids.alternate_package,
        path_repository_id: Some(ids.path_repository),
    };
    let metadata = PublishedMetadata {
        arch: None,
        filename: "patterns.xml",
        name: "development",
        path_repository_id: None,
    };
    let entries = [
        PublishedEntry::Binary(binary),
        PublishedEntry::Pattern(metadata),
        PublishedEntry::Binary(PublishedBinary {
            filename: "x86_64/example-10-1.rpm",
            version: "10",
            versrel: "10-1",
            version_sort_key: &[10],
            package_id: ids.package,
            ..binary
        }),
        PublishedEntry::Repoinfo(PublishedMetadata {
            filename: "repodata/repomd.xml",
            name: "repository",
            ..metadata
        }),
        PublishedEntry::Pattern(PublishedMetadata {
            name: "server",
            ..metadata
        }),
    ];
    let expected = [
        "binary:example:10",
        "binary:example:2",
        "pattern:development",
        "pattern:server",
        "repoinfo:repository",
    ];

    let mut tx = pool.begin().await.expect("begin malformed staging");
    let duplicate_file = PublishedEntry::Binary(PublishedBinary {
        name: "different-name",
        ..binary
    });
    assert!(matches!(
        PgSearchProjection
            .stage_published(&mut tx, old, &[entries[0], duplicate_file])
            .await,
        Err(ProjectionError::Database(error))
            if error.as_database_error().is_some_and(|e| e.is_unique_violation())
    ));
    tx.rollback().await.expect("discard malformed batch");

    let mut tx = pool.begin().await.expect("begin initial staging");
    assert!(matches!(
        PgSearchProjection
            .require_published_complete(&mut tx, old)
            .await,
        Err(ProjectionError::Incomplete)
    ));
    assert_eq!(
        PgSearchProjection
            .stage_published(&mut tx, old, &entries)
            .await
            .expect("stage all published resource types"),
        ProjectionWrite::Recorded
    );
    tx.commit().await.expect("commit initial staging");
    let mut observer = pool.acquire().await.expect("acquire publication reader");
    assert!(current_publication(&mut observer).await.is_empty());

    let mut tx = pool.begin().await.expect("begin initial switch");
    switch(&mut tx, old, &inputs, false).await;
    tx.commit().await.expect("commit initial switch");
    assert_eq!(current_publication(&mut observer).await, expected);
    let actual: (Option<i64>, Option<i64>, Option<String>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT package_id, path_repository_id, versrel, version_sort_key
         FROM current_published_search_entries WHERE filename = $1",
    )
    .bind(binary.filename)
    .fetch_one(&mut *observer)
    .await
    .expect("load the binary's package, path, and version facts");
    assert_eq!(
        actual,
        (
            Some(ids.alternate_package),
            Some(ids.path_repository),
            Some("2-1".into()),
            Some(vec![2]),
        )
    );

    let failed = begin_publication(pool, ids.repository, "failed").await;
    let mut tx = pool.begin().await.expect("begin failure record");
    assert!(matches!(
        PgSearchProjection
            .stage_published(&mut tx, old, &entries)
            .await,
        Err(ProjectionError::Stale)
    ));
    PgPublishedRepos
        .mark_failed(&mut tx, failed.repository_id, failed.generation, "failed")
        .await
        .expect("record failed publication");
    tx.commit().await.expect("commit failure");
    assert_eq!(current_publication(&mut observer).await, expected);

    let mut tx = pool.begin().await.expect("begin withdrawal request");
    advisory::xact_lock(&mut tx, "publish-request", &ids.repository.to_string())
        .await
        .expect("lock withdrawal requests");
    let (arch, _) = inputs.first_key_value().expect("fixture architecture");
    let target = Target {
        repository_id: ids.repository,
        arch: arch.clone(),
    };
    PgPublishWithdrawals
        .withdraw(
            &mut tx,
            &target,
            Some(&["producer".parse().expect("valid producer name")]),
        )
        .await
        .expect("request one producer's withdrawal");
    let captured = PgPublishWithdrawals
        .list(&mut tx, ids.repository, None)
        .await
        .expect("read captured withdrawal")
        .into_iter()
        .map(|row| AppliedWithdrawal {
            arch: row.arch,
            package_name: row.package_name,
            seq: row.seq,
        })
        .collect::<Vec<_>>();
    tx.commit().await.expect("commit withdrawal intent");
    assert_eq!(current_publication(&mut observer).await, expected);

    let next = begin_publication(pool, ids.repository, "partial-withdrawal").await;
    let remaining = [entries[0], entries[1], entries[3], entries[4]];
    let mut tx = pool.begin().await.expect("begin aborted switch");
    assert_eq!(
        PgSearchProjection
            .stage_published(&mut tx, next, &remaining)
            .await
            .expect("stage a partial withdrawal"),
        ProjectionWrite::Recorded
    );
    switch(&mut tx, next, &inputs, false).await;
    tx.rollback()
        .await
        .expect("roll back projection and switch");
    assert_eq!(current_publication(&mut observer).await, expected);

    let mut reader = pool.begin().await.expect("begin isolated page read");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *reader)
        .await
        .expect("pin a read snapshot");
    let matches: i64 = sqlx::query_scalar("SELECT count(*) FROM current_published_search_entries")
        .fetch_one(&mut *reader)
        .await
        .expect("count the old snapshot");
    assert_eq!(matches, 5);

    let mut tx = pool.begin().await.expect("begin withdrawal switch");
    advisory::xact_lock(&mut tx, "publish-request", &ids.repository.to_string())
        .await
        .expect("lock withdrawal requests");
    assert_eq!(
        PgSearchProjection
            .stage_published(&mut tx, next, &remaining)
            .await
            .expect("restage projection rolled back with switch"),
        ProjectionWrite::Recorded
    );
    let generation = switch(&mut tx, next, &inputs, false).await;
    PgPublishWithdrawals
        .settle(&mut tx, ids.repository, &captured, &inputs)
        .await
        .expect("settle withdrawal alongside the switch");
    tx.commit().await.expect("commit partial withdrawal");
    assert_eq!(current_publication(&mut reader).await, expected);
    reader.commit().await.expect("finish isolated page read");
    assert_eq!(&current_publication(&mut observer).await, &expected[1..]);

    let mut tx = pool.begin().await.expect("begin full withdrawal");
    advisory::xact_lock(&mut tx, "publish-request", &ids.repository.to_string())
        .await
        .expect("lock withdrawal requests");
    PgPublishedRepos
        .unpublish(&mut tx, ids.repository, generation)
        .await
        .expect("clear current snapshot");
    tx.commit().await.expect("commit full withdrawal");
    assert!(current_publication(&mut observer).await.is_empty());
    drop(observer);
    db.close().await;
}

#[tokio::test]
async fn backfill_fences_generation_and_pointer_and_records_complete_empty_batches() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let ids = fixture(pool).await;
    let old = begin_publication(pool, ids.repository, "legacy-empty").await;
    let mut tx = pool.begin().await.expect("begin legacy switch");
    let generation = PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            ids.repository,
            old.generation,
            old.snapshot,
            &PublishInputs::new(),
            true,
        )
        .await
        .expect("pre-projection publisher switches an empty snapshot");
    tx.commit().await.expect("commit legacy switch");
    let capture = PublishedVersion { generation, ..old };

    let next = begin_publication(pool, ids.repository, "next").await;
    let mut tx = pool.begin().await.expect("begin backfill");
    assert!(matches!(
        PgSearchProjection
            .backfill_published(&mut tx, capture, &[])
            .await,
        Err(ProjectionError::Stale)
    ));
    assert!(matches!(
        PgSearchProjection
            .backfill_published(&mut tx, next, &[])
            .await,
        Err(ProjectionError::Stale)
    ));
    assert_eq!(
        PgSearchProjection
            .backfill_published(
                &mut tx,
                PublishedVersion {
                    snapshot: capture.snapshot,
                    ..next
                },
                &[]
            )
            .await
            .expect("backfill the snapshot still served while publishing"),
        ProjectionWrite::Recorded
    );
    assert_eq!(
        PgSearchProjection
            .stage_published(&mut tx, next, &[])
            .await
            .expect("stage a new complete empty snapshot"),
        ProjectionWrite::Recorded
    );
    let generation = switch(&mut tx, next, &PublishInputs::new(), true).await;
    tx.commit().await.expect("commit empty batch and switch");

    let mut tx = pool.begin().await.expect("begin replay");
    assert_eq!(
        PgSearchProjection
            .backfill_published(&mut tx, PublishedVersion { generation, ..next }, &[])
            .await
            .expect("recognize an empty batch committed by the publisher"),
        ProjectionWrite::AlreadyComplete
    );
    assert!(matches!(
        PgSearchProjection
            .backfill_published(
                &mut tx,
                PublishedVersion {
                    generation,
                    ..capture
                },
                &[]
            )
            .await,
        Err(ProjectionError::Stale)
    ));
    tx.commit().await.expect("commit replay");
    db.close().await;
}
