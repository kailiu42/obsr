#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::time::Duration;

use obsr_db::source::meta::{FlagSpec, GroupSpec, PackageMetaChildren, PersonSpec};
use obsr_db::source::packages::{
    DevelopmentPackage, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm::{self, projection};
use obsr_db::testing::TestDb;
use obsr_model::scm::ScmUrl;
use obsr_model::types::{FlagKind, FlagState, LocalRole, Rev};
use sqlx::PgTransaction;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, Lines};
use tokio::time::timeout;

type TestError = Box<dyn std::error::Error>;

const LOG_BEGIN: &str = "SELECT 'SCM projection begin'";
const LOG_END: &str = "SELECT 'SCM projection end'";
const SINGLE_LINK_TREE: &str = "11111111111111111111111111111111";
const MULTI_FILE_TREE: &str = "22222222222222222222222222222222";
const LINK_MD5: &str = "33333333333333333333333333333333";

#[tokio::test]
async fn projection_matches_package_metadata_and_selects_the_right_incarnations_and_heads()
-> Result<(), TestError> {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await?;
    let project = seed_project(&mut tx).await?;
    let devel_project = PgProjects.create(&mut tx, &"Devel".parse()?).await?;
    PgPackages
        .create(&mut tx, devel_project.id, &"target".parse()?)
        .await?;
    sqlx::query("INSERT INTO users (login) VALUES ('Zed'), ('Alice')")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO groups (title) VALUES ('Zebra'), ('alpha')")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO flags (project_id, kind, state, position) VALUES ($1, 'lock', 'enable', 0)",
    )
    .bind(project)
    .execute(&mut *tx)
    .await?;
    scm::set_source(
        &mut tx,
        project,
        None,
        &ScmUrl::parse("https://example.invalid/project#main")?,
    )
    .await?;
    let mut expected = HashMap::new();
    let hidden = create_package(&mut tx, project, "bare").await?;
    archive(&mut tx, hidden, "2026-12-23 12:00:00+00").await?;
    let bare = create_package(&mut tx, project, "bare").await?;
    expected.insert(bare, PgPackages.load_meta(&mut tx, bare).await?);
    let lower_id = create_package(&mut tx, project, "retired").await?;
    archive(&mut tx, lower_id, "2026-12-23 12:00:00+00").await?;
    let retired = create_package(&mut tx, project, "retired").await?;
    let active = create_package(&mut tx, project, "active").await?;
    let rich = PackageMetaSpec {
        fields: PackageFields {
            title: "Package title".into(),
            description: "Description".into(),
            url: Some("https://example.invalid".into()),
            releasename: Some("released".into()),
            bcntsynctag: Some("shared-tag".into()),
            devel_package: Some(DevelopmentPackage {
                project: devel_project.name,
                package: "target".parse()?,
            }),
        },
        children: PackageMetaChildren {
            flags: vec![
                FlagSpec {
                    kind: FlagKind::Lock,
                    state: FlagState::Enable,
                    repository: None,
                    arch: None,
                },
                FlagSpec {
                    kind: FlagKind::Build,
                    state: FlagState::Disable,
                    repository: None,
                    arch: Some("x86_64".parse()?),
                },
            ],
            people: vec![
                PersonSpec {
                    login: "Zed".parse()?,
                    role: LocalRole::Maintainer,
                },
                PersonSpec {
                    login: "Alice".parse()?,
                    role: LocalRole::Maintainer,
                },
            ],
            groups: vec![
                GroupSpec {
                    title: "alpha".parse()?,
                    role: LocalRole::Maintainer,
                },
                GroupSpec {
                    title: "Zebra".parse()?,
                    role: LocalRole::Maintainer,
                },
            ],
        },
        scmsync: Some(ScmUrl::parse("https://example.invalid/pkg#main")?),
    };
    for id in [active, retired] {
        PgPackages.replace_meta(&mut tx, id, &rich).await?;
        expected.insert(id, PgPackages.load_meta(&mut tx, id).await?);
        insert_head_history(&mut tx, id).await?;
    }
    // The same `_link` in a later tree with any other entry is not a single-file link.
    sqlx::query(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login, comment)
         VALUES ($1, 2, $2, 'Alice', 'second revision')",
    )
    .bind(active)
    .bind(MULTI_FILE_TREE)
    .execute(&mut *tx)
    .await?;
    archive(&mut tx, retired, "2026-12-23 12:00:00+00").await?;
    let older_date = create_package(&mut tx, project, "retired").await?;
    archive(&mut tx, older_date, "2026-12-22 12:00:00+00").await?;

    let projected = projection::load(&mut tx, project).await?;
    assert_eq!(
        projected.live.iter().map(|row| row.id).collect::<Vec<_>>(),
        [active, bare]
    );
    assert_eq!(
        projected
            .archived
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        [retired]
    );
    for row in projected.live.iter().chain(&projected.archived) {
        assert_eq!(&row.meta, &expected[&row.id], "metadata of {}", row.name);
        assert_eq!(row.locked, row.id != bare, "lock rule of {}", row.name);
    }
    assert!(projected.live[1].head.is_none());
    let head = projected.live[0].head.as_ref().expect("live HEAD");
    assert_eq!(head.rev, Rev::new(2));
    assert_eq!(head.srcmd5.as_str(), MULTI_FILE_TREE);
    assert_eq!(head.comment.as_deref(), Some("second revision"));
    assert_eq!(head.link_md5, None);
    let head = projected.archived[0].head.as_ref().expect("archived HEAD");
    assert_eq!(head.rev, Rev::new(1));
    assert_eq!(head.srcmd5.as_str(), SINGLE_LINK_TREE);
    assert_eq!(head.comment.as_deref(), Some("first revision"));
    assert_eq!(
        head.link_md5.as_ref().map(|md5| md5.as_str()),
        Some(LINK_MD5)
    );
    tx.rollback().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn projection_uses_four_statements_for_one_and_one_thousand_packages() -> Result<(), TestError>
{
    // The external server's role and logs aren't controlled by the fixture.
    if std::env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
        return Ok(());
    }
    let db = TestDb::start().await;
    let mut stderr = db
        .follow_docker_stderr()
        .expect("Docker stderr reader")
        .lines();
    let mut tx = db.db().pool().begin().await?;
    let project = seed_project(&mut tx).await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL log_statement = 'all'")
        .execute(&mut *tx)
        .await?;
    let mut start = 1;
    for end in [1_i32, 1_000] {
        sqlx::query(
            "INSERT INTO packages (project_id, name)
             SELECT $1, 'package-' || number
             FROM generate_series($2::integer, $3::integer) AS series(number)",
        )
        .bind(project)
        .bind(start)
        .bind(end)
        .execute(&mut *tx)
        .await?;
        start = end + 1;

        sqlx::query(LOG_BEGIN).execute(&mut *tx).await?;
        let packages = projection::load(&mut tx, project).await?;
        sqlx::query(LOG_END).execute(&mut *tx).await?;
        let statements = statement_logs(&mut stderr, pid).await;
        assert_eq!(
            statements.len(),
            4,
            "statements for {end} packages: {statements:?}"
        );
        assert_eq!(packages.live.len(), usize::try_from(end)?);
        assert!(packages.archived.is_empty());
    }
    tx.rollback().await?;
    db.close().await;
    Ok(())
}

async fn seed_project(tx: &mut PgTransaction<'_>) -> Result<i64, TestError> {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(&mut **tx)
    .await?;
    Ok(PgProjects.create(tx, &"Projection".parse()?).await?.id)
}

async fn create_package(
    tx: &mut PgTransaction<'_>,
    project: i64,
    name: &str,
) -> Result<i64, TestError> {
    Ok(PgPackages.create(tx, project, &name.parse()?).await?.id)
}

async fn archive(tx: &mut PgTransaction<'_>, id: i64, deleted_at: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE packages SET deleted_at = $2::text::timestamptz WHERE id = $1")
        .bind(id)
        .bind(deleted_at)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn insert_head_history(tx: &mut PgTransaction<'_>, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH blob AS (
             INSERT INTO source_blobs (package_id, md5, sha256, size)
             VALUES ($1, $4, repeat('0', 64), 0) RETURNING *
         ), trees AS (
             INSERT INTO source_trees (package_id, srcmd5)
             VALUES ($1, $2), ($1, $3) RETURNING *
         )
         INSERT INTO source_tree_entries (package_id, srcmd5, name, md5, sha256, size)
         SELECT trees.package_id, trees.srcmd5, '_link', blob.md5, blob.sha256, blob.size
         FROM trees CROSS JOIN blob
         UNION ALL
         SELECT $1, $3, 'other.txt', md5, sha256, size FROM blob",
    )
    .bind(id)
    .bind(SINGLE_LINK_TREE)
    .bind(MULTI_FILE_TREE)
    .bind(LINK_MD5)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login, comment)
         VALUES ($1, 1, $2, 'Alice', 'first revision')",
    )
    .bind(id)
    .bind(SINGLE_LINK_TREE)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn statement_logs(stderr: &mut Lines<impl AsyncBufRead + Unpin>, pid: i32) -> Vec<String> {
    let backend = format!(" [{pid}]");
    timeout(Duration::from_secs(10), async {
        let mut between_markers = false;
        let mut statements = Vec::new();
        while let Some(line) = stderr.next_line().await.expect("read Docker stderr") {
            let Some((prefix, log)) = line.split_once(" LOG:") else {
                continue;
            };
            if !prefix.ends_with(backend.as_str()) {
                continue;
            }
            let Some((entry, statement)) = log.trim_start().split_once(": ") else {
                continue;
            };
            if entry != "statement" && !entry.starts_with("execute ") {
                continue;
            }
            match statement {
                LOG_BEGIN => between_markers = true,
                LOG_END if between_markers => return statements,
                _ if between_markers => statements.push(line),
                _ => {}
            }
        }
        panic!("Docker stderr ended before the projection end marker for PID {pid}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for the projection end marker for PID {pid}"))
}
