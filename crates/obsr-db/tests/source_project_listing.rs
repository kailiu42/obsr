#![cfg(feature = "testing")]

use obsr_db::source::packages::{PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{
    PageLimit, PgProjects, ProjectError, ProjectListQuery, ProjectMetaSpec, ProjectPage,
    ProjectRepository, ProjectViewer, validate_exclude_pattern,
};
use obsr_db::testing::TestDb;
use sqlx::{PgConnection, PgTransaction};

async fn fixture() -> TestDb {
    let db = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(db.db().pool())
    .await
    .expect("seed shards");
    db
}

async fn project(tx: &mut PgTransaction<'_>, name: &str, title: &str) -> i64 {
    let p = PgProjects
        .create(tx, &name.parse().expect("name"))
        .await
        .expect("create");
    let mut spec = ProjectMetaSpec::default();
    spec.fields.title = title.into();
    PgProjects
        .replace_meta(tx, p.id, &spec)
        .await
        .expect("title");
    p.id
}

fn query(limit: u16) -> ProjectListQuery<'static> {
    ProjectListQuery {
        search: None,
        exclude_pattern: None,
        after: None,
        limit: PageLimit::new(limit).expect("limit"),
    }
}

async fn page(conn: &mut PgConnection, q: ProjectListQuery<'_>) -> ProjectPage {
    PgProjects
        .list_visible_page(conn, ProjectViewer::Anonymous, &q)
        .await
        .expect("page")
}

fn names(page: &ProjectPage) -> Vec<&str> {
    page.items.iter().map(|item| item.name.as_str()).collect()
}

#[tokio::test]
async fn literal_search_and_case_sensitive_exclusion() {
    let db = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin");
    for (name, title) in [
        ("Home:x", ""),
        ("home:alice", "100%"),
        ("home:alice:branches:x", "build_path"),
        ("homework", "a\\b"),
        ("lang:python", "über tools"),
    ] {
        project(&mut tx, name, title).await;
    }
    let q = query(10);
    let all = page(&mut tx, q).await;
    assert_eq!(
        names(&all),
        [
            "Home:x",
            "home:alice",
            "home:alice:branches:x",
            "homework",
            "lang:python"
        ]
    );
    assert_eq!(all.items[0].title, "");
    assert_eq!(all.items[4].title, "über tools");
    for (term, expected) in [
        ("PYTHON", "lang:python"),
        ("ÜBER", "lang:python"),
        ("%", "home:alice"),
        ("_", "home:alice:branches:x"),
        ("\\", "homework"),
    ] {
        let found = page(
            &mut tx,
            ProjectListQuery {
                search: Some(term),
                ..q
            },
        )
        .await;
        assert_eq!(names(&found), [expected], "term {term}");
    }
    assert_eq!(
        page(
            &mut tx,
            ProjectListQuery {
                search: Some(""),
                exclude_pattern: Some(" \t"),
                ..q
            }
        )
        .await,
        all
    );
    let filtered = page(
        &mut tx,
        ProjectListQuery {
            exclude_pattern: Some("^home:.+"),
            ..q
        },
    )
    .await;
    assert_eq!(names(&filtered), ["Home:x", "homework", "lang:python"]);
    assert!(matches!(
        PgProjects
            .list_visible_page(
                &mut tx,
                ProjectViewer::Admin,
                &ProjectListQuery {
                    search: Some("a\0b"),
                    ..q
                }
            )
            .await,
        Err(ProjectError::InvalidSearch)
    ));
}

#[tokio::test]
async fn invalid_patterns_fail_even_when_no_row_reaches_the_filter() {
    let db = fixture().await;
    let mut conn = db.db().pool().acquire().await.expect("connection");
    sqlx::query("SET plan_cache_mode = force_generic_plan")
        .execute(&mut *conn)
        .await
        .expect("generic plans");
    validate_exclude_pattern(&mut conn, "^home:.+")
        .await
        .expect("valid");
    assert!(
        matches!(validate_exclude_pattern(&mut conn, "(").await, Err(ProjectError::InvalidExcludePattern { message }) if !message.is_empty())
    );
    let end = "Z".parse().expect("cursor");
    for after in [None, Some(&end)] {
        if after.is_some() {
            let mut tx = db.db().pool().begin().await.expect("begin");
            project(&mut tx, "A", "").await;
            tx.commit().await.expect("commit");
        }
        let q = ProjectListQuery {
            after,
            exclude_pattern: Some("("),
            ..query(2)
        };
        assert!(matches!(
            PgProjects
                .list_visible_page(&mut conn, ProjectViewer::Anonymous, &q)
                .await,
            Err(ProjectError::InvalidExcludePattern { .. })
        ));
    }
}

#[tokio::test]
async fn cursor_survives_deletion_and_name_reuse() {
    let db = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin");
    let empty = page(&mut tx, query(2)).await;
    assert!(empty.items.is_empty());
    assert_eq!(empty.next_after, None);
    let b = project(&mut tx, "B", "").await;
    let a = project(&mut tx, "a", "").await;
    project(&mut tx, "c", "").await;
    let first = page(&mut tx, query(1)).await;
    assert_eq!(names(&first), ["B"]);
    let cursor = first.next_after.expect("next page");
    assert_eq!(cursor.as_str(), "B");
    let gap = "D".parse().expect("cursor");
    let exact = page(
        &mut tx,
        ProjectListQuery {
            after: Some(&gap),
            ..query(2)
        },
    )
    .await;
    assert_eq!(names(&exact), ["a", "c"]);
    assert_eq!(exact.next_after, None);
    let more = page(&mut tx, query(2)).await;
    assert_eq!(more.next_after.expect("extra row").as_str(), "a");
    PgProjects.soft_delete(&mut tx, b).await.expect("archive B");
    project(&mut tx, "B", "replacement").await;
    PgProjects.soft_delete(&mut tx, a).await.expect("archive a");
    let last = page(
        &mut tx,
        ProjectListQuery {
            after: Some(&cursor),
            ..query(1)
        },
    )
    .await;
    assert_eq!(names(&last), ["c"]);
    assert_eq!(last.next_after, None);
}

#[tokio::test]
async fn summaries_follow_live_packages_and_their_owning_project() {
    let db = fixture().await;
    let mut tx = db.db().pool().begin().await.expect("begin");
    let id = project(&mut tx, "Factory", "").await;
    let other = project(&mut tx, "Other", "").await;
    for (owner, name, title, archive) in [
        (id, "a", "old", true),
        (id, "gone", "", true),
        (id, "a", "new", false),
        (id, "B", "", false),
        (other, "other", "", false),
    ] {
        let pkg = PgPackages
            .create(&mut tx, owner, &name.parse().expect("name"))
            .await
            .expect("create package");
        let mut spec = PackageMetaSpec::default();
        spec.fields.title = title.into();
        PgPackages
            .replace_meta(&mut tx, pkg.id, &spec)
            .await
            .expect("package title");
        if archive {
            PgPackages
                .soft_delete(&mut tx, pkg.id)
                .await
                .expect("archive package");
        }
    }
    let live = PgPackages.list_summaries(&mut tx, id).await.expect("list");
    assert_eq!(
        live.iter()
            .map(|p| (p.name.as_str(), p.title.as_str()))
            .collect::<Vec<_>>(),
        [("B", ""), ("a", "new")]
    );
    PgProjects.soft_delete(&mut tx, id).await.expect("archive");
    for missing in [id, -1] {
        assert!(
            PgPackages
                .list_summaries(&mut tx, missing)
                .await
                .expect("missing")
                .is_empty()
        );
    }
    PgProjects.undelete(&mut tx, id).await.expect("restore");
    assert_eq!(
        PgPackages
            .list_summaries(&mut tx, id)
            .await
            .expect("restored"),
        live
    );
}
