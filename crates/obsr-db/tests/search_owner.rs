#![cfg(feature = "testing")]

use obsr_db::search::owner::{
    Development, OwnerFact, OwnerOptions, OwnerPage, OwnerPrincipal, OwnerTarget, PageRequest,
    PgOwners,
};
use obsr_db::source::projects::ProjectViewer;
use obsr_db::testing::TestDb;
use obsr_model::types::LocalRole;
use sqlx::{PgConnection, PgPool};

#[path = "search_owner/binary_candidates.rs"]
mod binary_candidates;

const OWNERS: &[LocalRole] = &[LocalRole::Maintainer, LocalRole::Bugowner];

async fn setup(projects: &[&str]) -> TestDb {
    let db = TestDb::start().await;
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         )
         INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT n.name, s.id, r.id FROM shards s, shards r, unnest($1::text[]) n(name)
          WHERE s.kind = 'src' AND r.kind = 'repo'",
    )
    .bind(projects)
    .execute(db.db().pool())
    .await
    .expect("seed live project identities");
    db
}

async fn seed(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .expect("seed owner fixtures");
}

#[tokio::test]
async fn owner_scopes_are_visible_cycle_safe_and_recent() {
    let db = setup(&["Root", "Root:Leaf", "Dev", "Hop"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO users (login) VALUES ('member'), ('alice'), ('bob'), ('parent');
        INSERT INTO groups (title) VALUES ('Dev-Team');
        INSERT INTO group_members (user_id, group_id)
        SELECT u.id, g.id FROM users u, groups g WHERE u.login = 'member';
        INSERT INTO packages (project_id, name)
        SELECT id, 'sample' FROM projects WHERE name <> 'Root';
        UPDATE packages k SET devel_package_id = target.id
          FROM projects p, projects d, packages target
         WHERE p.id = k.project_id AND d.id = target.project_id
           AND (p.name, d.name) IN (('Root:Leaf', 'Dev'), ('Dev', 'Hop'), ('Hop', 'Root:Leaf'));
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name IN ('Root', 'Dev');
        INSERT INTO role_assignments (project_id, user_id, role)
        SELECT p.id, u.id, 'maintainer' FROM projects p, users u
         WHERE (p.name, u.login) IN (('Root', 'parent'), ('Root:Leaf', 'bob'));
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT p.id, k.id, u.id, 'maintainer'
          FROM projects p JOIN packages k ON k.project_id = p.id, users u
         WHERE (p.name, u.login) IN (('Root:Leaf', 'alice'), ('Hop', 'bob'));
        INSERT INTO role_assignments (project_id, package_id, group_id, role)
        SELECT p.id, NULL, g.id, 'reader' FROM projects p, groups g WHERE p.name = 'Dev'
        UNION ALL
        SELECT p.id, k.id, g.id, 'bugowner'
          FROM projects p JOIN packages k ON k.project_id = p.id, groups g WHERE p.name = 'Dev';
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let member = sqlx::query_scalar("SELECT id FROM users WHERE login = 'member'")
        .fetch_one(&mut *conn)
        .await
        .expect("read group member's ID");
    let leaf = "Root:Leaf".parse().expect("valid project name");
    let sample = "sample".parse().expect("valid package name");
    let target = OwnerTarget::Package {
        project: Some(&leaf),
        name: &sample,
    };
    let options = OwnerOptions {
        development: Development::Follow,
        ..OwnerOptions::default()
    };
    for (viewer, expected) in [
        (ProjectViewer::Anonymous, &["Root:Leaf", "Root:Leaf"][..]),
        (
            ProjectViewer::User { user_id: member },
            &["Root:Leaf", "Root:Leaf", "Dev", "Hop"],
        ),
        (
            ProjectViewer::Admin,
            &["Root:Leaf", "Root:Leaf", "Root", "Dev", "Hop"],
        ),
    ] {
        let page = PgOwners
            .owners(&mut conn, viewer, target, options)
            .await
            .expect("resolve visible ownership scopes");
        assert!(
            page.items
                .iter()
                .map(|item| item.scope.project.as_str())
                .eq(expected.iter().copied()),
            "unexpected scopes for {viewer:?}: {page:?}"
        );
    }

    let group = "dev-team".parse().expect("valid group title");
    let viewer = ProjectViewer::User { user_id: member };
    let by_group = PgOwners
        .owners(&mut conn, viewer, OwnerTarget::Group(&group), options)
        .await
        .expect("look up direct owner assignments by group");
    let [fact] = by_group.items.as_slice() else {
        panic!("expected the direct assignment only: {by_group:?}");
    };
    assert_eq!(fact.role, LocalRole::Bugowner);
    assert_eq!(fact.scope, fact.origin);
    assert_eq!(
        fact.principal,
        OwnerPrincipal::Group("Dev-Team".parse().expect("valid stored group title"))
    );

    let alice = "alice".parse().expect("valid login");
    let by_user = PgOwners
        .owners(&mut conn, viewer, OwnerTarget::User(&alice), options)
        .await
        .expect("look up direct assignments by user");
    assert_eq!(
        by_user.items.len(),
        1,
        "reverse lookup must not add project owners"
    );
    assert_eq!(by_user.items[0].principal, OwnerPrincipal::User(alice));

    let limited = PgOwners
        .owners(
            &mut conn,
            viewer,
            target,
            OwnerOptions {
                page: PageRequest::new(1, 2).expect("valid page request"),
                ..options
            },
        )
        .await
        .expect("page past the two original assignments");
    assert!(
        limited.limited,
        "the next development assignment is after this page"
    );
    assert_eq!(limited.items[0].development_depth, 1);
    assert_eq!(limited.items[0].scope.project.as_str(), "Dev");

    seed(pool, "DELETE FROM group_members").await;
    let after = PgOwners
        .owners(&mut conn, viewer, target, options)
        .await
        .expect("re-evaluate group visibility");
    assert!(
        after.items.iter().all(|item| item.development_depth == 0),
        "a revoked intermediate grant cannot disclose the rest of the chain: {after:?}"
    );
}

async fn assert_development_pages(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    target: OwnerTarget<'_>,
    expected: &[(&str, i32)],
) {
    for (offset, scope) in expected.iter().copied().map(Some).chain([None]).enumerate() {
        let page = PgOwners
            .owners(
                conn,
                viewer,
                target,
                OwnerOptions {
                    development: Development::Follow,
                    page: PageRequest::new(1, offset.try_into().expect("small test offset"))
                        .expect("valid page request"),
                    ..OwnerOptions::default()
                },
            )
            .await
            .expect("page through development ownership");
        assert!(
            page.items
                .iter()
                .map(|fact| (fact.scope.project.as_str(), fact.development_depth))
                .eq(scope),
            "unexpected owner facts at offset {offset} for {expected:?}: {page:?}"
        );
        assert_eq!(
            page.limited,
            offset + 1 < expected.len(),
            "wrong continuation at offset {offset} for {expected:?}: {page:?}"
        );
    }
}

#[tokio::test]
async fn development_owner_pages_filter_each_hop_by_source_read_access() {
    let db = setup(&["A", "B", "C"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO users (login) VALUES ('alice'), ('reader');
        INSERT INTO packages (project_id, name)
        SELECT id, 'sample' FROM projects;
        UPDATE packages k SET devel_package_id = target.id
          FROM projects p, projects d, packages target
         WHERE p.id = k.project_id AND d.id = target.project_id
           AND (p.name, d.name) IN (('A', 'B'), ('B', 'C'));
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT k.project_id, k.id, 'sourceaccess', 'disable', 0
          FROM packages k JOIN projects p ON p.id = k.project_id WHERE p.name IN ('B', 'C');
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer' FROM packages k, users u WHERE u.login = 'alice';
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let reader = sqlx::query_scalar("SELECT id FROM users WHERE login = 'reader'")
        .fetch_one(&mut *conn)
        .await
        .expect("read viewer's ID");
    let viewer = ProjectViewer::User { user_id: reader };
    let a = "A".parse().expect("valid project name");
    let b = "B".parse().expect("valid project name");
    let sample = "sample".parse().expect("valid package name");
    let target = OwnerTarget::Package {
        project: Some(&a),
        name: &sample,
    };
    let direct = PgOwners
        .owners(
            &mut conn,
            viewer,
            OwnerTarget::Package {
                project: Some(&b),
                name: &sample,
            },
            OwnerOptions::default(),
        )
        .await
        .expect("look up the metadata-visible intermediate package");
    assert!(
        matches!(direct.items.as_slice(), [fact] if fact.scope.project == b),
        "B must be metadata-visible without source read access: {direct:?}"
    );

    assert_development_pages(&mut conn, viewer, target, &[("A", 0)]).await;
    for (project, expected) in [
        ("B", &[("A", 0), ("B", 1)][..]),
        ("C", &[("A", 0), ("B", 1), ("C", 2)][..]),
    ] {
        sqlx::query(
            "INSERT INTO role_assignments (project_id, package_id, user_id, role)
             SELECT p.id, k.id, $2, 'reader' FROM projects p JOIN packages k ON k.project_id = p.id
              WHERE p.name = $1",
        )
        .bind(project)
        .bind(reader)
        .execute(&mut *conn)
        .await
        .expect("grant package source read access");
        assert_development_pages(&mut conn, viewer, target, expected).await;
    }

    sqlx::query(
        "DELETE FROM role_assignments r USING projects p
          WHERE r.project_id = p.id AND p.name = 'B' AND r.role = 'reader' AND r.user_id = $1",
    )
    .bind(reader)
    .execute(&mut *conn)
    .await
    .expect("revoke intermediate source read access, leaving C readable");
    assert_development_pages(&mut conn, viewer, target, &[("A", 0)]).await;
}

async fn missing(conn: &mut PgConnection, viewer: ProjectViewer) -> Vec<(String, String)> {
    PgOwners
        .missing_owners(conn, viewer, None, OWNERS, PageRequest::default())
        .await
        .expect("look up unowned visible packages")
        .items
        .into_iter()
        .map(|item| {
            (
                item.project.into(),
                item.package.expect("missing source package").into(),
            )
        })
        .collect()
}

#[tokio::test]
async fn missing_owners_excludes_hidden_deleted_and_actively_owned_packages() {
    let db = setup(&["Public", "Inherited", "Hidden", "Deleted"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO users (login, suspended_at) VALUES ('active', NULL), ('suspended', now());
        INSERT INTO groups (title) VALUES ('maintained'), ('no-active-members');
        INSERT INTO group_members (user_id, group_id)
        SELECT u.id, g.id FROM users u, groups g
         WHERE (u.login, g.title) IN (('active', 'maintained'), ('suspended', 'no-active-members'));
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'Hidden';
        INSERT INTO packages (project_id, name)
        SELECT id, name FROM projects WHERE name <> 'Public'
        UNION ALL
        SELECT p.id, n.name FROM projects p,
            unnest(ARRAY['archived', 'by-group', 'by-user', 'empty-group', 'reviewed', 'suspended']) n(name)
         WHERE p.name = 'Public';
        UPDATE projects SET deleted_at = now() WHERE name = 'Deleted';
        UPDATE packages SET deleted_at = now() WHERE name = 'archived';
        INSERT INTO role_assignments (project_id, user_id, role)
        SELECT p.id, u.id, 'maintainer' FROM projects p, users u
         WHERE p.name = 'Inherited' AND u.login = 'active';
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id,
               CASE WHEN k.name = 'reviewed' THEN 'reviewer' ELSE 'maintainer' END
          FROM packages k, users u
         WHERE (k.name, u.login) IN (('suspended', 'suspended'), ('by-user', 'active'), ('reviewed', 'active'));
        INSERT INTO role_assignments (project_id, package_id, group_id, role)
        SELECT k.project_id, k.id, g.id, 'bugowner' FROM packages k, groups g
         WHERE (k.name, g.title) IN (('by-group', 'maintained'), ('empty-group', 'no-active-members'));
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let cases = [
        (
            ProjectViewer::Anonymous,
            &[
                ("Public", "empty-group"),
                ("Public", "reviewed"),
                ("Public", "suspended"),
            ][..],
        ),
        (
            ProjectViewer::Admin,
            &[
                ("Hidden", "Hidden"),
                ("Public", "empty-group"),
                ("Public", "reviewed"),
                ("Public", "suspended"),
            ],
        ),
    ];
    for (viewer, expected) in cases {
        let actual = missing(&mut conn, viewer).await;
        assert!(
            actual
                .iter()
                .map(|(project, name)| (project.as_str(), name.as_str()))
                .eq(expected.iter().copied()),
            "wrong missing-owner set for {viewer:?}: {actual:?}"
        );
    }
}

async fn binary_owner(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    name: &str,
) -> OwnerPage<OwnerFact> {
    PgOwners
        .owners(
            conn,
            viewer,
            OwnerTarget::Binary {
                project: None,
                name,
            },
            OwnerOptions::default(),
        )
        .await
        .expect("resolve a binary through its current publication")
}

#[tokio::test]
async fn binary_ownership_requires_a_current_snapshot_and_visible_readable_edges() {
    let db = setup(&["Publisher", "Sources", "SecretPath"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO users (login) VALUES ('alice');
        INSERT INTO packages (project_id, name)
        SELECT p.id, n.name FROM projects p, unnest(ARRAY['regular', 'protected']) n(name)
         WHERE p.name = 'Sources';
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'SecretPath';
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT project_id, id, 'sourceaccess', 'disable', 0 FROM packages WHERE name = 'protected';
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer' FROM packages k, users u;
        INSERT INTO repositories (project_id, name)
        SELECT id, 'standard' FROM projects WHERE name <> 'Sources';
        INSERT INTO published_search_batches (repository_id, snapshot)
        SELECT r.id, n.snapshot FROM repositories r JOIN projects p ON p.id = r.project_id,
               unnest(ARRAY['first', 'staged']) n(snapshot) WHERE p.name = 'Publisher';
        INSERT INTO published_search_entries
            (repository_id, snapshot, kind, arch, filename, name, version, versrel,
             version_sort_key, package_id, path_repository_id)
        SELECT b.repository_id, b.snapshot, 'binary', 'x86_64', k.name || '.rpm', 'example', '1',
               '1-1', decode('01', 'hex'), k.id, NULL
          FROM published_search_batches b, packages k
         WHERE (b.snapshot, k.name) IN (('first', 'regular'), ('staged', 'protected'))
        UNION ALL
        SELECT b.repository_id, b.snapshot, 'binary', 'x86_64', 'via-path.rpm', 'via-path', '1',
               '1-1', decode('01', 'hex'), k.id, path.id
          FROM published_search_batches b, packages k, repositories path, projects p
         WHERE b.snapshot = 'first' AND k.name = 'regular' AND path.project_id = p.id
           AND p.name = 'SecretPath';
        INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
        SELECT repository_id, snapshot, 1, 'published', now() FROM published_search_batches
         WHERE snapshot = 'first';
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let first = binary_owner(&mut conn, ProjectViewer::Anonymous, "example").await;
    let [fact] = first.items.as_slice() else {
        panic!("a staged binary must not add owner facts: {first:?}");
    };
    assert_eq!(
        fact.origin.package.as_ref().map(|name| name.as_str()),
        Some("regular")
    );
    assert_eq!(
        fact.publication_project.as_ref().map(|name| name.as_str()),
        Some("Publisher")
    );
    assert!(
        binary_owner(&mut conn, ProjectViewer::Anonymous, "via-path")
            .await
            .items
            .is_empty(),
        "an inaccessible path cannot appear through published ownership"
    );
    assert_eq!(
        binary_owner(&mut conn, ProjectViewer::Admin, "via-path")
            .await
            .items
            .len(),
        1
    );

    seed(
        pool,
        "UPDATE published_repos SET current_snapshot = 'staged', generation = 2",
    )
    .await;
    assert!(
        binary_owner(&mut conn, ProjectViewer::Anonymous, "example")
            .await
            .items
            .is_empty(),
        "the previous snapshot and protected producer are not eligible"
    );
    let active = binary_owner(&mut conn, ProjectViewer::Admin, "example").await;
    assert_eq!(
        active.items[0]
            .origin
            .package
            .as_ref()
            .map(|name| name.as_str()),
        Some("protected")
    );

    seed(
        pool,
        "UPDATE published_repos SET current_snapshot = NULL, state = 'unpublished', published_at = NULL",
    )
    .await;
    assert!(
        binary_owner(&mut conn, ProjectViewer::Admin, "example")
            .await
            .items
            .is_empty(),
        "withdrawn snapshots do not supply owner facts"
    );
}
