#![cfg(feature = "testing")]

use std::sync::Arc;

use obsr_db::source::project_services::{
    NewProjectService, PgProjectServices, ProjectServiceError, ProjectServiceRepository,
};
use obsr_db::source::revisions::{
    NewRevision, PgSources, PseudoEntry, SourceRepository, TreeEntry,
};
use obsr_db::source::services::{self, NewRun, ProjectVersion, RunSelector};
use obsr_db::testing::TestDb;
use obsr_model::service::ServiceMark;
use obsr_model::types::{Login, Rev, Sha256, SrcMd5};
use obsr_model::xml::ProjectServices;
use sqlx::PgPool;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const XML: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
    <services>\r\n  <!-- caf\xc3\xa9 -->\r\n</services>\r\n";

#[tokio::test]
async fn retains_original_definition_bytes_after_deletion() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    seed_shards(pool).await;
    let project = create_project(pool).await;
    let author = "alice".parse().expect("valid login");
    let deleter = "bob".parse().expect("valid login");
    let digest: Sha256 = "8a165d63e7b73281f7728363b76390d0191bf8b3adce0598f1fc01eec95bbd4f"
        .parse()
        .expect("valid SHA-256");

    let mut tx = pool.begin().await.expect("begin definition changes");
    assert!(matches!(
        PgProjectServices
            .commit(
                &mut tx,
                project,
                NewProjectService {
                    content: Some(br#"<services><service name="obs_scm"/></services>"#),
                    user_login: &author,
                }
            )
            .await,
        Err(ProjectServiceError::InvalidDefinition)
    ));
    let first = PgProjectServices
        .commit(
            &mut tx,
            project,
            NewProjectService {
                content: Some(XML),
                user_login: &author,
            },
        )
        .await
        .expect("write project service definition");
    let deleted = PgProjectServices
        .commit(
            &mut tx,
            project,
            NewProjectService {
                content: None,
                user_login: &deleter,
            },
        )
        .await
        .expect("delete project service definition");
    tx.commit().await.expect("publish definition history");

    let mut conn = pool.acquire().await.expect("acquire history reader");
    assert_eq!(first.project_id, project);
    assert_eq!(first.rev, Rev::new(1));
    assert_eq!(first.content.as_deref(), Some(XML));
    assert_eq!(first.sha256.as_ref(), Some(&digest));
    assert_eq!(first.user_login, author);
    assert_eq!(first.time.nanosecond(), 0);
    assert_eq!(deleted.rev, Rev::new(2));
    assert_eq!(deleted.content, None);
    assert_eq!(deleted.sha256, None);
    assert_eq!(deleted.user_login, deleter);
    assert_eq!(
        PgProjectServices
            .get(&mut conn, project, Some(first.rev))
            .await
            .expect("load historical definition")
            .as_ref(),
        Some(&first),
    );
    assert_eq!(
        PgProjectServices
            .get(&mut conn, project, None)
            .await
            .expect("load definition HEAD")
            .as_ref(),
        Some(&deleted),
    );
    assert_eq!(
        PgProjectServices
            .history(&mut conn, project)
            .await
            .expect("load definition history"),
        [first, deleted],
    );
    let packages = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM packages WHERE project_id = $1"#,
        project,
    )
    .fetch_one(&mut *conn)
    .await
    .expect("count packages in project");
    assert_eq!(
        packages, 0,
        "project service history must not create a package"
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn concurrent_writes_and_deletions_form_one_ordered_history() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    seed_shards(pool).await;
    let project = create_project(pool).await;
    let content: [Option<&[u8]>; 4] = [Some(XML), None, Some(b"<services/>"), None];
    let start = Arc::new(Barrier::new(content.len()));
    let mut jobs = JoinSet::new();
    for content in content {
        let (pool, start) = (pool.clone(), Arc::clone(&start));
        jobs.spawn(async move {
            let author = "alice".parse().expect("valid login");
            start.wait().await;
            let mut tx = pool.begin().await.expect("begin definition change");
            let row = PgProjectServices
                .commit(
                    &mut tx,
                    project,
                    NewProjectService {
                        content,
                        user_login: &author,
                    },
                )
                .await
                .expect("append a concurrent revision");
            tx.commit().await.expect("commit a concurrent revision");
            assert_eq!(row.content.as_deref(), content);
            row
        });
    }
    let mut written = Vec::new();
    while let Some(outcome) = jobs.join_next().await {
        written.push(outcome.expect("concurrent writer finished"));
    }
    written.sort_unstable_by_key(|row| row.rev.get());

    let mut conn = pool.acquire().await.expect("acquire history reader");
    let history = PgProjectServices
        .history(&mut conn, project)
        .await
        .expect("load concurrent definition history");
    assert!(history.iter().map(|row| row.rev.get()).eq(1..=4));
    assert_eq!(history, written);
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn rollback_and_project_recreation_do_not_leak_definition_history() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    seed_shards(pool).await;
    let original = create_project(pool).await;
    let author: Login = "alice".parse().expect("valid login");
    let definition = NewProjectService {
        content: Some(XML),
        user_login: &author,
    };

    let mut tx = pool.begin().await.expect("begin discarded definition");
    PgProjectServices
        .commit(&mut tx, original, definition)
        .await
        .expect("append discarded definition");
    tx.rollback().await.expect("discard definition");

    let mut tx = pool.begin().await.expect("begin definition");
    let persisted = PgProjectServices
        .commit(&mut tx, original, definition)
        .await
        .expect("append definition after rollback");
    assert_eq!(persisted.rev, Rev::new(1));
    tx.commit().await.expect("commit definition");
    sqlx::query!(
        "UPDATE projects SET deleted_at = now() WHERE id = $1",
        original
    )
    .execute(pool)
    .await
    .expect("soft-delete original project");
    let replacement = create_project(pool).await;

    let mut tx = pool.begin().await.expect("begin replacement definition");
    assert!(matches!(
        PgProjectServices
            .commit(&mut tx, original, definition)
            .await,
        Err(ProjectServiceError::NotFound)
    ));
    assert_eq!(
        PgProjectServices
            .get(&mut tx, original, Some(persisted.rev))
            .await
            .expect("look up deleted project's definition"),
        None,
    );
    assert!(
        PgProjectServices
            .history(&mut tx, original)
            .await
            .expect("look up deleted project's history")
            .is_empty()
    );
    assert_eq!(
        PgProjectServices
            .get(&mut tx, replacement, None)
            .await
            .expect("look up replacement project's definition"),
        None,
    );
    let new = PgProjectServices
        .commit(&mut tx, replacement, definition)
        .await
        .expect("write replacement project's first definition");
    assert_eq!(new.rev, Rev::new(1));
    tx.commit().await.expect("commit replacement definition");
    test.close().await;
}

#[tokio::test]
async fn frozen_plan_keeps_the_exact_project_version_across_deletion() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    seed_shards(pool).await;
    let project = create_project(pool).await;
    let actor = "alice".parse().expect("login");
    let bytes = br#"<services><service name="set_version"><param name="version">1.0</param></service></services>"#;
    let definition = ProjectServices::parse(bytes).expect("valid definition");
    let mut tx = pool.begin().await.expect("transaction");
    for content in [Some(bytes.as_slice()), None] {
        PgProjectServices
            .commit(
                &mut tx,
                project,
                NewProjectService {
                    content,
                    user_login: &actor,
                },
            )
            .await
            .expect("append definition");
    }
    let package: i64 =
        sqlx::query_scalar("INSERT INTO packages (project_id,name) VALUES ($1,'pkg') RETURNING id")
            .bind(project)
            .fetch_one(&mut *tx)
            .await
            .expect("package");
    let tree: SrcMd5 = "a".repeat(32).parse().expect("tree");
    let mark = ServiceMark("b".repeat(32).parse().expect("mark"));
    PgSources
        .put_tree(
            &mut tx,
            package,
            &tree,
            &[TreeEntry::Pseudo {
                kind: PseudoEntry::Service,
                md5: mark.0.clone(),
            }],
        )
        .await
        .expect("tree");
    let rev = PgSources
        .insert_revision(
            &mut tx,
            package,
            NewRevision {
                rev: Rev::new(1),
                vrev: None,
                srcmd5: &tree,
                version: None,
                user_login: &actor,
                comment: None,
                request_id: None,
            },
            None,
        )
        .await
        .expect("revision");
    let version = |n| ProjectVersion {
        project_id: project,
        rev: Rev::new(n),
    };
    let run = NewRun {
        package_id: package,
        revision_id: rev.id,
        mark: &mark,
        plan: definition.local_plan(),
        projects: &[version(1)],
        actor: &actor,
    };
    for projects in [
        vec![version(2)],
        vec![version(3)],
        vec![version(1), version(1)],
    ] {
        assert!(
            services::enqueue(
                &mut tx,
                NewRun {
                    projects: &projects,
                    ..run
                }
            )
            .await
            .is_err()
        );
    }
    let id = services::enqueue(&mut tx, run)
        .await
        .expect("freeze historical definition");
    assert!(
        services::enqueue(
            &mut tx,
            NewRun {
                projects: &[],
                ..run
            }
        )
        .await
        .is_err()
    );
    let saved = services::get(&mut tx, RunSelector::Id(id))
        .await
        .expect("read")
        .expect("run");
    assert_eq!(saved.projects, [version(1)]);
    assert_eq!(&saved.plan, definition.local_plan());
    tx.commit().await.expect("commit snapshot");
    test.close().await;
}

#[tokio::test]
async fn link_only_and_mixed_definitions_round_trip_by_revision() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    seed_shards(pool).await;
    let project = create_project(pool).await;
    let actor = "alice".parse().expect("login");
    let definitions: [&[u8]; 2] = [
        br#"<services><link project="Base"/></services>"#,
        b"<services>\r\n<link project='Base'/><!-- retain -->\
          <service name='set_version'/><link project='Other:Base'/>\r\n</services>",
    ];
    let mut tx = pool.begin().await.expect("begin history");
    for bytes in definitions {
        PgProjectServices
            .commit(
                &mut tx,
                project,
                NewProjectService {
                    content: Some(bytes),
                    user_login: &actor,
                },
            )
            .await
            .expect("commit unresolved project links");
    }
    tx.commit().await.expect("publish history");
    let mut conn = pool.acquire().await.expect("history reader");
    for (rev, expected) in [1, 2].into_iter().zip(definitions) {
        let row = PgProjectServices
            .get(&mut conn, project, Some(Rev::new(rev)))
            .await
            .expect("read history")
            .expect("stored revision");
        assert_eq!(row.content.as_deref(), Some(expected));
    }
    drop(conn);
    test.close().await;
}

async fn seed_shards(pool: &PgPool) {
    sqlx::query!(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
            ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
            ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(pool)
    .await
    .expect("create fixture shards");
}

async fn create_project(pool: &PgPool) -> i64 {
    sqlx::query_scalar!(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ('SourceTest', (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo'))
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create fixture project")
}
