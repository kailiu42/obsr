use obsr_db::search::owner::{
    BinaryOwnerCandidate, Development, OwnerOptions, OwnerPage, OwnerPrincipal, OwnerTarget,
    PageRequest, PgOwners,
};
use obsr_db::source::projects::ProjectViewer;
use obsr_model::types::{LocalRole, ProjectName};
use sqlx::{PgConnection, PgPool};

use super::{OWNERS, seed, setup};

async fn package_id(conn: &mut PgConnection, project: &str, package: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT k.id FROM packages k JOIN projects p ON p.id = k.project_id
          WHERE p.name = $1 AND k.name = $2 AND k.deleted_at IS NULL",
    )
    .bind(project)
    .bind(package)
    .fetch_one(conn)
    .await
    .expect("read the live package identity")
}

async fn candidates(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    binary: &str,
    development: Development,
) -> OwnerPage<BinaryOwnerCandidate> {
    PgOwners
        .binary_candidates(
            conn,
            viewer,
            binary,
            None,
            development,
            PageRequest::default(),
        )
        .await
        .expect("read binary owner candidates")
}

async fn publish_packages(pool: &PgPool, producer: &str, packages: &[&str]) {
    seed(
        pool,
        r"
        INSERT INTO repositories (project_id, name)
        SELECT id, 'standard' FROM projects WHERE name = 'Publisher';
        INSERT INTO published_search_batches (repository_id, snapshot)
        SELECT id, 'current' FROM repositories;
        INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
        SELECT repository_id, snapshot, 1, 'published', now() FROM published_search_batches;
        ",
    )
    .await;
    sqlx::query(
        "INSERT INTO published_search_entries
            (repository_id, snapshot, kind, arch, filename, name, version, versrel,
             version_sort_key, package_id)
         SELECT b.repository_id, b.snapshot, 'binary', 'x86_64', k.name || '.rpm', k.name, '1',
                '1-1', decode('01', 'hex'), k.id
           FROM published_search_batches b, packages k JOIN projects p ON p.id = k.project_id
          WHERE p.name = $1 AND k.name = ANY($2)",
    )
    .bind(producer)
    .bind(packages)
    .execute(pool)
    .await
    .expect("publish binaries named after their producing packages");
}

async fn assert_terminal(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    producer: (&str, &str),
    development: Development,
    expected: Option<(i64, &str, &str)>,
) {
    let (project, binary) = producer;
    let page = candidates(conn, viewer, binary, development).await;
    let [candidate] = page.items.as_slice() else {
        panic!("expected the producer to remain for {binary}: {page:?}");
    };
    assert_eq!(candidate.publication_project.as_str(), "Publisher");
    assert_eq!(candidate.producer.project.as_str(), project);
    assert_eq!(candidate.producer.package.as_str(), binary);
    assert_eq!(
        candidate.development.as_ref().map(|package| (
            package.package_id,
            package.project.as_str(),
            package.package.as_str()
        )),
        expected,
        "wrong development terminal for {binary} with {viewer:?} and {development:?}"
    );
}

#[tokio::test]
async fn binary_candidates_keep_unowned_cross_project_producers_and_page_publications() {
    let db = setup(&["Publisher", "Publisher:Other", "Sources"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT id, 'sample' FROM projects WHERE name IN ('Publisher', 'Sources')
        UNION ALL
        SELECT id, 'inactive' FROM projects WHERE name = 'Sources';
        INSERT INTO users (login, suspended_at) VALUES ('distractor', NULL), ('suspended', now());
        INSERT INTO groups (title) VALUES ('inactive-team');
        INSERT INTO group_members (user_id, group_id)
        SELECT u.id, g.id FROM users u, groups g WHERE u.login = 'suspended';
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer'
          FROM packages k JOIN projects p ON p.id = k.project_id, users u
         WHERE (p.name, k.name, u.login) IN (
             ('Publisher', 'sample', 'distractor'), ('Sources', 'inactive', 'suspended')
         );
        INSERT INTO role_assignments (project_id, package_id, group_id, role)
        SELECT k.project_id, k.id, g.id, 'bugowner' FROM packages k, groups g
         WHERE k.name = 'inactive';
        INSERT INTO repositories (project_id, name)
        SELECT id, 'standard' FROM projects WHERE name IN ('Publisher', 'Publisher:Other')
        UNION ALL
        SELECT id, 'extra' FROM projects WHERE name = 'Publisher';
        INSERT INTO published_search_batches (repository_id, snapshot)
        SELECT id, 'current' FROM repositories;
        INSERT INTO published_search_entries
            (repository_id, snapshot, kind, arch, filename, name, version, versrel,
             version_sort_key, package_id)
        SELECT b.repository_id, b.snapshot, 'binary', arch, k.name || '.rpm',
               CASE WHEN k.name = 'sample' THEN 'example' ELSE k.name END,
               '1', '1-1', decode('01', 'hex'), k.id
          FROM published_search_batches b, packages k JOIN projects p ON p.id = k.project_id,
               unnest(ARRAY['x86_64', 'aarch64']) AS arches(arch)
         WHERE p.name = 'Sources';
        INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
        SELECT repository_id, snapshot, 1, 'published', now() FROM published_search_batches;
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let viewer = ProjectViewer::Anonymous;
    let publisher: ProjectName = "Publisher".parse().expect("valid publication project");
    let sources: ProjectName = "Sources".parse().expect("valid producer project");
    let sample = package_id(&mut conn, "Sources", "sample").await;
    let inactive = package_id(&mut conn, "Sources", "inactive").await;
    for (offset, publication, limited) in [
        (0, Some("Publisher"), true),
        (1, Some("Publisher:Other"), false),
        (2, None, false),
    ] {
        let page = PgOwners
            .binary_candidates(
                &mut conn,
                viewer,
                "example",
                None,
                Development::Ignore,
                PageRequest::new(1, offset).expect("valid candidate page"),
            )
            .await
            .expect("read one page of deduplicated publication matches");
        assert!(
            page.items
                .iter()
                .map(|candidate| candidate.publication_project.as_str())
                .eq(publication),
            "wrong publication page at offset {offset}: {page:?}"
        );
        assert_eq!(
            page.limited, limited,
            "wrong continuation at offset {offset}"
        );
        if let [candidate] = page.items.as_slice() {
            assert_eq!(candidate.producer.package_id, sample);
            assert_eq!(candidate.producer.project, sources);
            assert_eq!(candidate.producer.package.as_str(), "sample");
        }
    }

    let wrong_project = PgOwners
        .binary_candidates(
            &mut conn,
            viewer,
            "example",
            Some(&sources),
            Development::Ignore,
            PageRequest::default(),
        )
        .await
        .expect("filter by exact publication project rather than the producer project");
    assert!(
        wrong_project.items.is_empty(),
        "producer project is not a publication filter"
    );
    for (binary, expected_id) in [("example", sample), ("inactive", inactive)] {
        let mut read = PgOwners
            .read_binary_candidates(
                &mut conn,
                viewer,
                binary,
                Some(&publisher),
                Development::Ignore,
                PageRequest::new(1, 0).expect("valid candidate page"),
            )
            .await
            .expect("open exact publication read");
        let page = read.candidates();
        let [candidate] = page.items.as_slice() else {
            panic!("expected a visible producer for {binary}, even without active roles: {page:?}");
        };
        assert_eq!(candidate.publication_project, publisher);
        assert_eq!(candidate.producer.package_id, expected_id);
        assert!(
            !page.limited,
            "the exact filter must exclude Publisher:Other"
        );
        let roles = read
            .roles(&[], PageRequest::default())
            .await
            .expect("read all roles");
        assert!(
            roles.items.is_empty() && !roles.limited,
            "{binary} unexpectedly has roles: {roles:?}"
        );
        read.finish().await.expect("finish publication read");
    }
}

#[tokio::test]
async fn binary_candidates_require_visible_current_publications_and_live_producer_ids() {
    let db = setup(&[
        "Publisher",
        "Sources",
        "HiddenPublication",
        "HiddenPath",
        "HiddenProducer",
    ])
    .await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT p.id, n.name FROM projects p, unnest(ARRAY['original', 'next', 'protected']) n(name)
         WHERE p.name = 'Sources'
        UNION ALL
        SELECT id, 'secret' FROM projects WHERE name = 'HiddenProducer';
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects
         WHERE name IN ('HiddenPublication', 'HiddenPath', 'HiddenProducer');
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT project_id, id, 'sourceaccess', 'disable', 0 FROM packages WHERE name = 'protected';
        INSERT INTO users (login) VALUES ('owner');
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer' FROM packages k, users u
         WHERE k.name = 'protected';
        INSERT INTO repositories (project_id, name)
        SELECT id, 'standard' FROM projects WHERE name IN ('Publisher', 'HiddenPublication', 'HiddenPath');
        INSERT INTO published_search_batches (repository_id, snapshot)
        SELECT r.id, 'current' FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE p.name IN ('Publisher', 'HiddenPublication')
        UNION ALL
        SELECT r.id, 'staged' FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE p.name = 'Publisher';
        INSERT INTO published_search_entries
            (repository_id, snapshot, kind, arch, filename, name, version, versrel,
             version_sort_key, package_id, path_repository_id)
        SELECT b.repository_id, b.snapshot, 'binary', 'x86_64', v.binary_name || '.rpm', v.binary_name, '1',
               '1-1', decode('01', 'hex'), k.id,
               CASE WHEN v.binary_name = 'hidden-path' THEN path.id END
          FROM published_search_batches b
          JOIN repositories r ON r.id = b.repository_id
          JOIN projects publication ON publication.id = r.project_id
          JOIN (VALUES ('Publisher', 'current', 'example', 'original'),
                       ('Publisher', 'staged', 'example', 'next'),
                       ('Publisher', 'current', 'hidden-path', 'original'),
                       ('Publisher', 'current', 'hidden-producer', 'secret'),
                       ('Publisher', 'current', 'protected-producer', 'protected'),
                       ('HiddenPublication', 'current', 'hidden-publication', 'original'))
            AS v(project, snapshot, binary_name, package) ON (publication.name, b.snapshot) = (v.project, v.snapshot)
          JOIN packages k ON k.name = v.package
          CROSS JOIN (SELECT r.id FROM repositories r JOIN projects p ON p.id = r.project_id
                       WHERE p.name = 'HiddenPath') path;
        INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
        SELECT repository_id, snapshot, 1, 'published', now() FROM published_search_batches
         WHERE snapshot = 'current';
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let anonymous = ProjectViewer::Anonymous;
    let admin = ProjectViewer::Admin;
    let ignore = Development::Ignore;
    let original_id = package_id(&mut conn, "Sources", "original").await;
    let next_id = package_id(&mut conn, "Sources", "next").await;
    let first = candidates(&mut conn, anonymous, "example", ignore).await;
    assert!(
        matches!(first.items.as_slice(), [candidate] if candidate.producer.package_id == original_id),
        "staged entries must not supply candidates: {first:?}"
    );
    assert!(
        candidates(&mut conn, admin, "example.rpm", ignore)
            .await
            .items
            .is_empty(),
        "the query matches the binary name, not its filename"
    );
    for binary in [
        "hidden-path",
        "hidden-producer",
        "protected-producer",
        "hidden-publication",
    ] {
        assert!(
            candidates(&mut conn, anonymous, binary, ignore)
                .await
                .items
                .is_empty(),
            "{binary} must not expose an inaccessible candidate"
        );
        let page = candidates(&mut conn, admin, binary, ignore).await;
        assert_eq!(
            page.items.len(),
            1,
            "admin positive control for {binary}: {page:?}"
        );
    }
    let source = "Sources".parse().expect("valid source project");
    let protected = "protected".parse().expect("valid package");
    let metadata = PgOwners
        .owners(
            &mut conn,
            anonymous,
            OwnerTarget::Package {
                project: Some(&source),
                name: &protected,
            },
            OwnerOptions::default(),
        )
        .await
        .expect("look up the protected producer directly by package");
    assert!(
        matches!(metadata.items.as_slice(), [fact] if fact.origin.package.as_ref() == Some(&protected)),
        "source denial must not be mistaken for hidden package metadata: {metadata:?}"
    );

    seed(
        pool,
        r"
        UPDATE packages SET deleted_at = now() WHERE name = 'original';
        INSERT INTO packages (project_id, name)
        SELECT id, 'original' FROM projects WHERE name = 'Sources';
        ",
    )
    .await;
    assert_ne!(
        package_id(&mut conn, "Sources", "original").await,
        original_id
    );
    assert!(
        candidates(&mut conn, admin, "example", ignore)
            .await
            .items
            .is_empty(),
        "a same-name replacement must not inherit the retired producer's publication"
    );

    seed(
        pool,
        r"
        UPDATE published_repos SET current_snapshot = 'staged', generation = 2
         WHERE repository_id IN (SELECT repository_id FROM published_search_batches WHERE snapshot = 'staged');
        ",
    )
    .await;
    let switched = candidates(&mut conn, anonymous, "example", ignore).await;
    assert!(
        matches!(switched.items.as_slice(), [candidate] if candidate.producer.package_id == next_id),
        "only the newly current producer is eligible: {switched:?}"
    );
    seed(
        pool,
        "UPDATE published_repos SET current_snapshot = NULL, state = 'unpublished', published_at = NULL",
    )
    .await;
    assert!(
        candidates(&mut conn, admin, "example", ignore)
            .await
            .items
            .is_empty(),
        "withdrawn snapshots must not supply candidates"
    );
}

#[tokio::test]
async fn binary_candidates_follow_the_unowned_terminal_and_prioritize_package_edges() {
    let db = setup(&["Publisher", "A", "B", "C", "Fallback"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT p.id, v.package FROM projects p
          JOIN (VALUES ('A', 'sample'), ('B', 'middle'), ('C', 'terminal'),
                       ('Fallback', 'sample'), ('Fallback', 'middle')) AS v(project, package)
            ON v.project = p.name;
        UPDATE projects SET devel_project_id = (SELECT id FROM projects WHERE name = 'Fallback')
         WHERE name = 'A';
        UPDATE packages k SET devel_package_id = target.id
          FROM packages target JOIN projects d ON d.id = target.project_id, projects p
         WHERE k.project_id = p.id AND (p.name, d.name) IN (('A', 'B'), ('B', 'C'));
        INSERT INTO users (login) VALUES ('producer-owner'), ('middle-owner');
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer'
          FROM packages k JOIN projects p ON p.id = k.project_id, users u
         WHERE (p.name, u.login) IN (('A', 'producer-owner'), ('B', 'middle-owner'));
        ",
    )
    .await;
    publish_packages(pool, "A", &["sample"]).await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let viewer = ProjectViewer::Anonymous;
    let producer = package_id(&mut conn, "A", "sample").await;
    let terminal = package_id(&mut conn, "C", "terminal").await;
    assert_terminal(
        &mut conn,
        viewer,
        ("A", "sample"),
        Development::Ignore,
        None,
    )
    .await;
    let mut read = PgOwners
        .read_binary_candidates(
            &mut conn,
            viewer,
            "sample",
            None,
            Development::Follow,
            PageRequest::default(),
        )
        .await
        .expect("follow explicit A-to-B-to-C chain instead of A's project edge");
    let page = read.candidates();
    let [candidate] = page.items.as_slice() else {
        panic!("expected A's producer: {page:?}");
    };
    assert_eq!(candidate.producer.package_id, producer);
    let endpoint = candidate
        .development
        .as_ref()
        .expect("unowned C is the terminal");
    assert_eq!(
        (
            endpoint.package_id,
            endpoint.project.as_str(),
            endpoint.package.as_str()
        ),
        (terminal, "C", "terminal")
    );
    let facts = read
        .roles(OWNERS, PageRequest::default())
        .await
        .expect("read A and C owners");
    assert!(
        matches!(facts.items.as_slice(), [fact] if fact.package_id == producer
            && matches!(&fact.principal, OwnerPrincipal::User(login) if login.as_str() == "producer-owner")),
        "the owned intermediate B does not supply a role for unowned C: {facts:?}"
    );
    read.finish().await.expect("finish development read");

    seed(
        pool,
        r"
        UPDATE packages SET devel_package_id = NULL WHERE project_id = (SELECT id FROM projects WHERE name = 'B');
        UPDATE projects SET devel_project_id = (SELECT id FROM projects WHERE name = 'Fallback')
         WHERE name = 'B';
        ",
    )
    .await;
    let fallback_middle = package_id(&mut conn, "Fallback", "middle").await;
    assert_terminal(
        &mut conn,
        viewer,
        ("A", "sample"),
        Development::Follow,
        Some((fallback_middle, "Fallback", "middle")),
    )
    .await;
    seed(
        pool,
        r"
        UPDATE packages k SET devel_package_id = target.id
          FROM packages target, projects p
         WHERE k.project_id = p.id AND p.name = 'Fallback' AND k.name = 'middle'
           AND target.name = 'terminal';
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT k.project_id, k.id, 'sourceaccess', 'disable', 0
          FROM packages k WHERE k.name = 'terminal';
        ",
    )
    .await;
    assert_terminal(
        &mut conn,
        viewer,
        ("A", "sample"),
        Development::Follow,
        Some((fallback_middle, "Fallback", "middle")),
    )
    .await;
    seed(
        pool,
        "UPDATE packages SET deleted_at = now() WHERE name = 'middle'
          AND project_id = (SELECT id FROM projects WHERE name = 'Fallback')",
    )
    .await;
    assert_terminal(
        &mut conn,
        viewer,
        ("A", "sample"),
        Development::Follow,
        None,
    )
    .await;

    seed(
        pool,
        "UPDATE packages SET devel_package_id = NULL WHERE project_id = (SELECT id FROM projects WHERE name = 'A')",
    )
    .await;
    let fallback = package_id(&mut conn, "Fallback", "sample").await;
    assert_terminal(
        &mut conn,
        viewer,
        ("A", "sample"),
        Development::Follow,
        Some((fallback, "Fallback", "sample")),
    )
    .await;
}

#[tokio::test]
async fn binary_candidates_stop_at_the_last_readable_development_package() {
    let db = setup(&["Publisher", "A", "B", "C", "Fallback"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT id, 'sample' FROM projects WHERE name <> 'Publisher';
        UPDATE packages k SET devel_package_id = target.id
          FROM projects p, projects d, packages target
         WHERE p.id = k.project_id AND d.id = target.project_id
           AND (p.name, d.name) IN (('A', 'B'), ('B', 'C'));
        UPDATE projects SET devel_project_id = (SELECT id FROM projects WHERE name = 'Fallback')
         WHERE name = 'A';
        INSERT INTO users (login) VALUES ('reader');
        ",
    )
    .await;
    publish_packages(pool, "A", &["sample"]).await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let reader = sqlx::query_scalar("SELECT id FROM users WHERE login = 'reader'")
        .fetch_one(&mut *conn)
        .await
        .expect("read the viewer's ID");
    let viewer = ProjectViewer::User { user_id: reader };
    let follow = Development::Follow;
    let terminal = package_id(&mut conn, "C", "sample").await;
    let expected = Some((terminal, "C", "sample"));
    let middle = package_id(&mut conn, "B", "sample").await;
    let last_readable = Some((middle, "B", "sample"));
    let fallback = package_id(&mut conn, "Fallback", "sample").await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, expected).await;
    for (project, stopped_at) in [
        ("B", Some((fallback, "Fallback", "sample"))),
        ("C", last_readable),
    ] {
        sqlx::query(
            "UPDATE packages k SET deleted_at = now() FROM projects p
              WHERE k.project_id = p.id AND p.name = $1",
        )
        .bind(project)
        .execute(&mut *conn)
        .await
        .expect("break the development edge with a retired target");
        assert_terminal(&mut conn, viewer, ("A", "sample"), follow, stopped_at).await;
        sqlx::query(
            "UPDATE packages k SET deleted_at = NULL FROM projects p
              WHERE k.project_id = p.id AND p.name = $1",
        )
        .bind(project)
        .execute(&mut *conn)
        .await
        .expect("restore the development target");
        sqlx::query(
            "INSERT INTO flags (project_id, kind, state, position)
             SELECT id, 'access', 'disable', 0 FROM projects WHERE name = $1",
        )
        .bind(project)
        .execute(&mut *conn)
        .await
        .expect("hide the development project");
        assert_terminal(&mut conn, viewer, ("A", "sample"), follow, stopped_at).await;
        assert_terminal(
            &mut conn,
            ProjectViewer::Admin,
            ("A", "sample"),
            follow,
            expected,
        )
        .await;
        sqlx::query(
            "DELETE FROM flags f USING projects p
              WHERE f.project_id = p.id AND p.name = $1 AND f.kind = 'access'",
        )
        .bind(project)
        .execute(&mut *conn)
        .await
        .expect("make the development project visible again");
    }

    seed(
        pool,
        r"
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'B';
        UPDATE packages k SET deleted_at = now() FROM projects p
         WHERE k.project_id = p.id AND p.name = 'Fallback';
        ",
    )
    .await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
    seed(
        pool,
        r"
        UPDATE packages k SET deleted_at = NULL FROM projects p
         WHERE k.project_id = p.id AND p.name = 'Fallback';
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT k.project_id, k.id, 'sourceaccess', 'disable', 0
          FROM packages k JOIN projects p ON p.id = k.project_id WHERE p.name = 'Fallback';
        ",
    )
    .await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
    seed(
        pool,
        r"
        DELETE FROM flags f USING projects p
         WHERE f.project_id = p.id AND p.name = 'Fallback' AND f.kind = 'sourceaccess';
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'Fallback';
        ",
    )
    .await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
    seed(
        pool,
        r"
        DELETE FROM flags f USING projects p
         WHERE f.project_id = p.id AND p.name = 'Fallback' AND f.kind = 'access';
        UPDATE projects SET deleted_at = now() WHERE name = 'Fallback';
        ",
    )
    .await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
    assert_terminal(
        &mut conn,
        ProjectViewer::Admin,
        ("A", "sample"),
        follow,
        expected,
    )
    .await;

    seed(
        pool,
        r"
        DELETE FROM flags f USING projects p
         WHERE f.project_id = p.id AND p.name = 'B' AND f.kind = 'access';
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT k.project_id, k.id, 'sourceaccess', 'disable', 0
          FROM packages k JOIN projects p ON p.id = k.project_id WHERE p.name IN ('B', 'C');
        ",
    )
    .await;
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
    for (project, visible_terminal) in [("B", last_readable), ("C", expected)] {
        sqlx::query(
            "INSERT INTO role_assignments (project_id, package_id, user_id, role)
             SELECT k.project_id, k.id, $2, 'reader' FROM packages k JOIN projects p ON p.id = k.project_id
              WHERE p.name = $1",
        )
        .bind(project)
        .bind(reader)
        .execute(&mut *conn)
        .await
        .expect("grant actual source read access to a development hop");
        assert_terminal(&mut conn, viewer, ("A", "sample"), follow, visible_terminal).await;
    }
    sqlx::query(
        "DELETE FROM role_assignments r USING projects p
          WHERE r.project_id = p.id AND p.name = 'B' AND r.role = 'reader' AND r.user_id = $1",
    )
    .bind(reader)
    .execute(&mut *conn)
    .await
    .expect("revoke the intermediate reader while C is still readable");
    assert_terminal(&mut conn, viewer, ("A", "sample"), follow, None).await;
}

#[tokio::test]
async fn binary_candidates_reject_cycles_and_bound_development_to_64_edges() {
    let db = setup(&["Publisher", "Sources"]).await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT p.id, 'walk-' || hop FROM projects p, generate_series(0, 65) AS hops(hop)
         WHERE p.name = 'Sources'
        UNION ALL
        SELECT p.id, n.name FROM projects p, unnest(ARRAY['self-loop', 'cycle-a', 'cycle-b', 'cycle-c']) n(name)
         WHERE p.name = 'Sources';
        UPDATE packages k SET devel_package_id = target.id
          FROM packages target, generate_series(0, 64) AS hops(hop)
         WHERE k.name = 'walk-' || hop AND target.name = 'walk-' || (hop + 1);
        UPDATE packages k SET devel_package_id = target.id
          FROM packages target
         WHERE (k.name, target.name) IN (
             ('self-loop', 'self-loop'), ('cycle-a', 'cycle-b'), ('cycle-b', 'cycle-c'), ('cycle-c', 'cycle-b')
         );
        ",
    )
    .await;
    publish_packages(
        pool,
        "Sources",
        &["walk-0", "walk-1", "self-loop", "cycle-a"],
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let terminal = package_id(&mut conn, "Sources", "walk-65").await;
    for (binary, expected) in [
        ("walk-1", Some((terminal, "Sources", "walk-65"))),
        ("walk-0", None),
        ("self-loop", None),
        ("cycle-a", None),
    ] {
        assert_terminal(
            &mut conn,
            ProjectViewer::Anonymous,
            ("Sources", binary),
            Development::Follow,
            expected,
        )
        .await;
    }
    seed(
        pool,
        r"
        INSERT INTO flags (project_id, package_id, kind, state, position)
        SELECT project_id, id, 'sourceaccess', 'disable', 0 FROM packages WHERE name = 'walk-65';
        ",
    )
    .await;
    let last_readable = package_id(&mut conn, "Sources", "walk-64").await;
    assert_terminal(
        &mut conn,
        ProjectViewer::Anonymous,
        ("Sources", "walk-0"),
        Development::Follow,
        Some((last_readable, "Sources", "walk-64")),
    )
    .await;
}

#[tokio::test]
async fn binary_candidate_roles_page_only_selected_packages_in_one_snapshot() {
    let db = setup(&[
        "Publisher",
        "Root",
        "Root:Hidden",
        "Root:Hidden:Source",
        "Dev",
        "Dev:Terminal",
        "Z:Next",
    ])
    .await;
    let pool = db.db().pool();
    seed(
        pool,
        r"
        INSERT INTO packages (project_id, name)
        SELECT p.id, v.package FROM projects p
          JOIN (VALUES ('Root:Hidden:Source', 'old'), ('Dev:Terminal', 'terminal'), ('Z:Next', 'next'))
            AS v(project, package) ON p.name = v.project;
        UPDATE packages SET devel_package_id = (SELECT id FROM packages WHERE name = 'terminal')
         WHERE name = 'old';
        INSERT INTO flags (project_id, kind, state, position)
        SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'Root:Hidden';
        INSERT INTO users (login) VALUES ('before'), ('after'), ('hidden'), ('dev-owner');
        INSERT INTO groups (title) VALUES ('owner-team');
        INSERT INTO group_members (user_id, group_id)
        SELECT u.id, g.id FROM users u, groups g WHERE u.login = 'before';
        INSERT INTO role_assignments (project_id, package_id, user_id, role)
        SELECT k.project_id, k.id, u.id, 'maintainer' FROM packages k, users u
         WHERE (k.name, u.login) IN (('old', 'before'), ('terminal', 'dev-owner'), ('next', 'before'));
        INSERT INTO role_assignments (project_id, user_id, role)
        SELECT p.id, u.id, v.role FROM projects p, users u,
          (VALUES ('Root:Hidden', 'hidden', 'maintainer'), ('Root:Hidden:Source', 'before', 'reviewer'),
                  ('Dev', 'dev-owner', 'bugowner')) AS v(project, login, role)
         WHERE (p.name, u.login) = (v.project, v.login);
        INSERT INTO role_assignments (project_id, group_id, role)
        SELECT p.id, g.id, 'bugowner' FROM projects p, groups g WHERE p.name = 'Root';
        INSERT INTO repositories (project_id, name)
        SELECT id, 'standard' FROM projects WHERE name = 'Publisher';
        INSERT INTO published_search_batches (repository_id, snapshot)
        SELECT r.id, n.snapshot FROM repositories r, unnest(ARRAY['current', 'staged']) n(snapshot);
        INSERT INTO published_search_entries
            (repository_id, snapshot, kind, arch, filename, name, version, versrel,
             version_sort_key, package_id)
        SELECT b.repository_id, b.snapshot, 'binary', 'x86_64', k.name || '.rpm', 'example', '1',
               '1-1', decode('01', 'hex'), k.id
          FROM published_search_batches b, packages k
         WHERE (b.snapshot, k.name) IN (('current', 'old'), ('current', 'next'), ('staged', 'next'));
        INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
        SELECT repository_id, snapshot, 1, 'published', now() FROM published_search_batches
         WHERE snapshot = 'current';
        ",
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire search connection");
    let viewer = ProjectViewer::Anonymous;
    let old = package_id(&mut conn, "Root:Hidden:Source", "old").await;
    let terminal = package_id(&mut conn, "Dev:Terminal", "terminal").await;
    let next = package_id(&mut conn, "Z:Next", "next").await;
    let mut read = PgOwners
        .read_binary_candidates(
            &mut conn,
            viewer,
            "example",
            None,
            Development::Follow,
            PageRequest::new(1, 0).expect("valid candidate page"),
        )
        .await
        .expect("open the first candidate page before the concurrent switch");
    let prior = read.candidates();
    let [candidate] = prior.items.as_slice() else {
        panic!("expected the original first candidate: {prior:?}");
    };
    assert!(
        prior.limited,
        "the old publication contains another producer"
    );
    assert_eq!(candidate.producer.package_id, old);
    assert_eq!(
        candidate
            .development
            .as_ref()
            .map(|package| package.package_id),
        Some(terminal)
    );

    // The read holds `conn` for its lifetime, so this writer must use another session.
    let mut writer = pool
        .begin()
        .await
        .expect("begin the writer transaction on a second connection");
    sqlx::raw_sql(
        r"
        SET LOCAL lock_timeout = '2s';
        UPDATE published_repos SET current_snapshot = 'staged', generation = 2;
        UPDATE role_assignments
           SET user_id = (SELECT id FROM users WHERE login = 'after')
         WHERE package_id IN (SELECT id FROM packages WHERE name IN ('old', 'next', 'terminal'));
        ",
    )
    .execute(&mut *writer)
    .await
    .expect("switch publication and replace package role assignments");
    writer
        .commit()
        .await
        .expect("commit the concurrent switch and role changes");

    let all = read
        .roles(&[], PageRequest::default())
        .await
        .expect("read roles from the original snapshot");
    let expected = [
        (
            old,
            "Root:Hidden:Source",
            Some("old"),
            LocalRole::Maintainer,
            OwnerPrincipal::User("before".parse().expect("valid login")),
        ),
        (
            old,
            "Root:Hidden:Source",
            None,
            LocalRole::Reviewer,
            OwnerPrincipal::User("before".parse().expect("valid login")),
        ),
        (
            old,
            "Root",
            None,
            LocalRole::Bugowner,
            OwnerPrincipal::Group("owner-team".parse().expect("valid group title")),
        ),
        (
            terminal,
            "Dev:Terminal",
            Some("terminal"),
            LocalRole::Maintainer,
            OwnerPrincipal::User("dev-owner".parse().expect("valid login")),
        ),
        (
            terminal,
            "Dev",
            None,
            LocalRole::Bugowner,
            OwnerPrincipal::User("dev-owner".parse().expect("valid login")),
        ),
    ];
    assert_eq!(
        all.items.len(),
        expected.len(),
        "hidden ancestors and off-page producers must not supply roles: {all:?}"
    );
    assert!(!all.limited);
    for (package_id, project, package, role, principal) in expected {
        assert!(
            all.items.iter().any(|fact| fact.package_id == package_id
                && fact.scope.project.as_str() == project
                && fact.scope.package.as_ref().map(|name| name.as_str()) == package
                && fact.role == role
                && fact.principal == principal),
            "missing {role:?} for {principal:?} on {project}/{package:?} at ID {package_id}: {all:?}"
        );
    }
    for (offset, fact) in all.items.iter().map(Some).chain([None]).enumerate() {
        let one = read
            .roles(
                &[],
                PageRequest::new(1, offset.try_into().expect("small test offset"))
                    .expect("valid role page"),
            )
            .await
            .expect("page through roles in the same snapshot");
        assert!(
            one.items.iter().eq(fact),
            "role pages must preserve the full page's order without skips or duplicates at {offset}: {one:?}"
        );
        assert_eq!(one.limited, offset + 1 < all.items.len());
    }
    let reviewers = read
        .roles(
            &[LocalRole::Reviewer],
            PageRequest::new(1, 0).expect("valid role page"),
        )
        .await
        .expect("filter roles before paging");
    assert!(
        matches!(reviewers.items.as_slice(), [fact] if fact.role == LocalRole::Reviewer && fact.package_id == old),
        "only the matching role belongs on the filtered page: {reviewers:?}"
    );
    assert!(!reviewers.limited);
    let finished = read.finish().await.expect("finish the original read");
    assert!(
        matches!(finished.items.as_slice(), [candidate] if candidate.producer.package_id == old
            && candidate.development.as_ref().is_some_and(|package| package.package_id == terminal))
            && finished.limited,
        "finish must return the original candidate page: {finished:?}"
    );

    let mut current = PgOwners
        .read_binary_candidates(
            &mut conn,
            viewer,
            "example",
            None,
            Development::Follow,
            PageRequest::default(),
        )
        .await
        .expect("open a new read after the switch");
    let page = current.candidates();
    assert!(
        matches!(page.items.as_slice(), [candidate] if candidate.producer.package_id == next
            && candidate.development.is_none())
            && !page.limited,
        "the new read must see the staged producer become current: {page:?}"
    );
    let facts = current
        .roles(OWNERS, PageRequest::default())
        .await
        .expect("see the new assignments");
    assert!(
        matches!(facts.items.as_slice(), [fact] if fact.package_id == next
            && fact.scope.package.as_ref().is_some_and(|name| name.as_str() == "next")
            && matches!(&fact.principal, OwnerPrincipal::User(login) if login.as_str() == "after")),
        "new roles must come from the new snapshot: {facts:?}"
    );
    current.finish().await.expect("finish the current read");
}
