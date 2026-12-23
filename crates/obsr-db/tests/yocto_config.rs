#![cfg(feature = "testing")]

use std::sync::Arc;

use obsr_db::source::projects::{PageLimit, PgProjects, ProjectRepository};
use obsr_db::testing::TestDb;
use obsr_db::yocto::config::{self, ConfigError, NewYoctoConfig};
use obsr_db::yocto::{domains, projects};
use obsr_model::yocto::YoctoRole;
use sqlx::PgPool;
use tokio::sync::Barrier;

const YAML: &str = "version: 1\n\
release: kirkstone\n\
bitbake: { project: home:alice }\n\
distro: poky\n\
repositories: { rpi5: { machine: raspberrypi5 } }\n\
targets: [core-image-minimal]\n";
const SHA256: &str = "5d225ecc339296a375e7c456c6be8e3b2ed9d419692fb175a0ecf5b2b2839922";

#[tokio::test]
async fn revisions_preserve_original_yaml_history_and_publish_matching_events() {
    let test = setup().await;
    let pool = test.db().pool();
    let project = create_project(pool, "ConfigTest", YoctoRole::Composition).await;
    let other = create_project(pool, "OtherConfig", YoctoRole::Composition).await;
    let alice = "alice".parse().expect("valid author");
    let bob = "bob".parse().expect("valid author");
    let edited = format!("# original comment: café\n{YAML}");
    let mut tx = pool.begin().await.expect("begin writing composition");
    let first = config::commit(
        &mut tx,
        project,
        NewYoctoConfig {
            content: YAML,
            user_login: &alice,
            comment: Some("Initial composition"),
        },
    )
    .await
    .expect("write revision one");
    let second = config::commit(
        &mut tx,
        project,
        NewYoctoConfig {
            content: &edited,
            user_login: &bob,
            comment: None,
        },
    )
    .await
    .expect("write revision two");
    let foreign = config::commit(
        &mut tx,
        other,
        NewYoctoConfig {
            content: &edited,
            user_login: &alice,
            comment: Some("Other project"),
        },
    )
    .await
    .expect("write a different composition's revision one");
    tx.commit().await.expect("publish config revisions");

    assert_eq!(first.rev, 1);
    assert_eq!(first.content, YAML);
    assert_eq!(first.sha256.as_str(), SHA256);
    assert_eq!(first.user_login, alice);
    assert_eq!(first.comment.as_deref(), Some("Initial composition"));
    assert_eq!(second.rev, 2);
    assert_eq!(second.content, edited);
    assert_ne!(second.sha256, first.sha256);
    assert_eq!(second.user_login, bob);
    let mut conn = pool.acquire().await.expect("acquire a history reader");
    assert_eq!(
        config::get(&mut conn, project, Some(1))
            .await
            .expect("read revision one"),
        Some(first.clone())
    );
    assert_eq!(
        config::get(&mut conn, project, None)
            .await
            .expect("read the latest revision"),
        Some(second.clone())
    );
    let one = PageLimit::new(1).expect("valid page limit");
    let two = PageLimit::new(2).expect("valid page limit");
    let exact = config::revision_page(&mut conn, project, Some(i64::MAX), two)
        .await
        .expect("read both revisions below a cursor beyond the head");
    assert_eq!(exact.items.len(), 2);
    assert_eq!(exact.next_before, None);
    for (summary, full) in exact.items.iter().zip([&second, &first]) {
        assert_eq!(summary.rev, full.rev);
        assert_eq!(summary.sha256, full.sha256);
        assert_eq!(summary.time, full.time);
        assert_eq!(summary.user_login, full.user_login);
        assert_eq!(summary.comment, full.comment);
    }

    let head = config::revision_page(&mut conn, project, None, one)
        .await
        .expect("read the newest revision");
    assert_eq!(head.items, exact.items[..1]);
    assert_eq!(head.next_before, Some(second.rev));
    let tail = config::revision_page(&mut conn, project, head.next_before, one)
        .await
        .expect("follow the exclusive revision cursor");
    assert_eq!(tail.items, exact.items[1..]);
    assert_eq!(tail.next_before, None);

    let out_of_range = config::revision_page(&mut conn, project, Some(0), one)
        .await
        .expect("read below the first revision number");
    assert!(out_of_range.items.is_empty());
    assert_eq!(out_of_range.next_before, None);
    let foreign_page = config::revision_page(&mut conn, other, None, two)
        .await
        .expect("read the other project's history");
    let [item] = &foreign_page.items[..] else {
        panic!("expected only the other project's revision: {foreign_page:?}");
    };
    assert_eq!(item.rev, foreign.rev);
    assert_eq!(item.comment, foreign.comment);
    assert_eq!(foreign_page.next_before, None);

    let emitted: Vec<(String, i64)> = sqlx::query_as(
        "SELECT payload ->> 'project', (payload ->> 'revision')::bigint
         FROM events WHERE kind = 'yocto.config.changed' ORDER BY id",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("read composition outbox");
    assert_eq!(
        emitted,
        [
            ("ConfigTest".to_owned(), 1),
            ("ConfigTest".to_owned(), 2),
            ("OtherConfig".to_owned(), 1),
        ]
    );
    drop(conn);
    let mut tx = pool.begin().await.expect("begin composition archive");
    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive composition");
    let archived = config::revision_page(&mut tx, project, None, two)
        .await
        .expect("read archive history");
    assert!(archived.items.is_empty());
    assert_eq!(archived.next_before, None);
    tx.commit().await.expect("publish composition archive");
    test.close().await;
}

#[tokio::test]
async fn concurrent_composition_updates_allocate_distinct_revisions() {
    let test = setup().await;
    let pool = test.db().pool();
    let project = create_project(pool, "ConcurrentComposition", YoctoRole::Composition).await;
    let start = Arc::new(Barrier::new(2));
    let spawn = |content: String| {
        let (pool, start) = (pool.clone(), Arc::clone(&start));
        tokio::spawn(async move {
            let login = "alice".parse().expect("valid author");
            let mut tx = pool.begin().await.expect("begin concurrent update");
            start.wait().await;
            let revision = config::commit(
                &mut tx,
                project,
                NewYoctoConfig {
                    content: &content,
                    user_login: &login,
                    comment: None,
                },
            )
            .await
            .expect("append a concurrent composition update");
            tx.commit().await.expect("commit concurrent update");
            assert_eq!(revision.content, content);
            revision
        })
    };
    let first = spawn(YAML.to_owned());
    let second = spawn(format!("# concurrent edit\n{YAML}"));
    let mut results = [
        first.await.expect("first writer"),
        second.await.expect("second writer"),
    ];
    results.sort_unstable_by_key(|revision| revision.rev);
    assert_eq!(results.each_ref().map(|revision| revision.rev), [1, 2]);
    let mut conn = pool.acquire().await.expect("acquire a history reader");
    let page = config::revision_page(
        &mut conn,
        project,
        None,
        PageLimit::new(2).expect("valid page limit"),
    )
    .await
    .expect("load concurrent history");
    assert_eq!(
        page.items
            .iter()
            .map(|summary| (summary.rev, &summary.sha256))
            .collect::<Vec<_>>(),
        [&results[1], &results[0]].map(|revision| (revision.rev, &revision.sha256))
    );
    assert_eq!(page.next_before, None);
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn rejects_invalid_yaml_wrong_roles_and_rolls_back_on_outbox_failure() {
    let test = setup().await;
    let pool = test.db().pool();
    let composition = create_project(pool, "Composition", YoctoRole::Composition).await;
    let layer = create_project(pool, "Layer", YoctoRole::Layer).await;
    let author = "alice".parse().expect("valid author");
    let valid = NewYoctoConfig {
        content: YAML,
        user_login: &author,
        comment: None,
    };
    let mut tx = pool.begin().await.expect("begin test writes");
    assert!(matches!(
        config::commit(
            &mut tx,
            composition,
            NewYoctoConfig {
                content: "version: 2",
                ..valid
            }
        )
        .await,
        Err(ConfigError::InvalidConfig(_))
    ));
    assert!(matches!(
        config::commit(&mut tx, layer, valid).await,
        Err(ConfigError::InvalidRole)
    ));
    sqlx::raw_sql(
        "CREATE FUNCTION reject_config_event() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected config event failure'; END $$;
         CREATE TRIGGER fail_config_event BEFORE INSERT ON events FOR EACH ROW
         WHEN (NEW.kind = 'yocto.config.changed') EXECUTE FUNCTION reject_config_event();",
    )
    .execute(&mut *tx)
    .await
    .expect("inject an outbox failure");
    assert!(matches!(
        config::commit(&mut tx, composition, valid).await,
        Err(ConfigError::Database(sqlx::Error::Database(error)))
            if error.message() == "injected config event failure"
    ));
    let empty = config::revision_page(
        &mut tx,
        composition,
        None,
        PageLimit::new(1).expect("valid page limit"),
    )
    .await
    .expect("load rolled-back history");
    assert!(empty.items.is_empty());
    assert_eq!(empty.next_before, None);
    sqlx::query("DROP FUNCTION reject_config_event() CASCADE")
        .execute(&mut *tx)
        .await
        .expect("remove failure injection");
    let accepted = config::commit(&mut tx, composition, valid)
        .await
        .expect("retry composition write");
    assert_eq!(
        accepted.rev, 1,
        "failure must not consume a revision number"
    );
    tx.commit().await.expect("commit the successful retry only");
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'yocto.config.changed'")
            .fetch_one(pool)
            .await
            .expect("count committed revision events");
    assert_eq!(events, 1);
    test.close().await;
}

#[tokio::test]
async fn composition_visibility_requires_both_projects_roles_and_ancestor_domains() {
    let test = setup().await;
    let pool = test.db().pool();
    let composition = create_project(pool, "Composition", YoctoRole::Composition).await;
    let layer = create_project(pool, "Layer", YoctoRole::Layer).await;
    let bitbake = create_project(pool, "Bitbake", YoctoRole::Bitbake).await;
    let mut tx = pool.begin().await.expect("begin domain assignments");
    let parent = domains::create_domain(&mut tx, "parent", None)
        .await
        .expect("parent domain");
    let child = domains::create_domain(&mut tx, "child", None)
        .await
        .expect("child domain");
    let sibling = domains::create_domain(&mut tx, "sibling", None)
        .await
        .expect("sibling domain");
    domains::set_parent(&mut tx, child.id, Some(parent.id))
        .await
        .expect("set child ancestry");
    domains::set_parent(&mut tx, sibling.id, Some(parent.id))
        .await
        .expect("set sibling ancestry");
    projects::set_domain(&mut tx, composition, Some(child.id))
        .await
        .expect("assign composition");
    projects::set_domain(&mut tx, layer, Some(parent.id))
        .await
        .expect("assign ancestor layer");
    assert!(
        projects::can_consume(&mut tx, composition, layer)
            .await
            .expect("ancestor visibility")
    );
    assert!(
        !projects::can_consume(&mut tx, layer, composition)
            .await
            .expect("reject wrong roles")
    );
    assert!(
        !projects::can_consume(&mut tx, composition, bitbake)
            .await
            .expect("reject no domain")
    );
    projects::set_domain(&mut tx, bitbake, Some(child.id))
        .await
        .expect("assign same domain");
    assert!(
        projects::can_consume(&mut tx, composition, bitbake)
            .await
            .expect("same-domain visibility")
    );
    projects::set_domain(&mut tx, layer, Some(sibling.id))
        .await
        .expect("move layer to sibling domain");
    assert!(
        !projects::can_consume(&mut tx, composition, layer)
            .await
            .expect("reject sibling domain")
    );
    projects::set_domain(&mut tx, composition, None)
        .await
        .expect("clear composition domain");
    assert!(
        !projects::can_consume(&mut tx, composition, bitbake)
            .await
            .expect("reject missing consumer domain")
    );
    tx.commit().await.expect("publish domain assignments");
    test.close().await;
}

async fn setup() -> TestDb {
    let test = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(test.db().pool())
    .await
    .expect("create fixture shards");
    test
}

async fn create_project(pool: &PgPool, name: &str, role: YoctoRole) -> i64 {
    let mut tx = pool.begin().await.expect("begin project setup");
    let project = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ($1, (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .expect("create fixture project");
    projects::install_role(&mut tx, project, role)
        .await
        .expect("install Yocto role");
    tx.commit().await.expect("publish fixture project");
    project
}
