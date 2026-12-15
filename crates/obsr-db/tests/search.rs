#![cfg(feature = "testing")]

use obsr_db::search::query::{Details, PgSearch, SearchError, SearchPage, SearchRow};
use obsr_db::source::projects::ProjectViewer;
use obsr_db::testing::TestDb;
use obsr_model::search::{Association, Comparison, Field, Page, Predicate, Resource};
use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, Postgres};

const ANONYMOUS: ProjectViewer = ProjectViewer::Anonymous;
const ADMIN: ProjectViewer = ProjectViewer::Admin;

async fn fixture(projects: &[&str]) -> (TestDb, PoolConnection<Postgres>) {
    let db = TestDb::start().await;
    let mut conn = db.db().pool().acquire().await.expect("search connection");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         )
         INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT p.name, s.id, r.id
         FROM unnest($1::text[]) AS p(name), shards s, shards r
         WHERE s.kind = 'src' AND r.kind = 'repo'",
    )
    .bind(projects)
    .execute(&mut *conn)
    .await
    .expect("seed projects");
    (db, conn)
}

async fn seed(conn: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(conn)
        .await
        .expect("seed search facts");
}

fn compare(field: Field, comparison: Comparison, value: &str) -> Predicate {
    Predicate::Compare {
        field,
        comparison,
        value: value.into(),
    }
}

fn eq(field: Field, value: &str) -> Predicate {
    compare(field, Comparison::Eq, value)
}

fn related(association: Association, predicate: Predicate) -> Predicate {
    Predicate::Related {
        association,
        predicate: Box::new(predicate),
    }
}

fn assert_rows(result: &SearchPage, expected: &[(&str, Option<&str>)]) {
    let rows: Vec<_> = result
        .rows
        .iter()
        .map(|row| (row.name.as_str(), row.project.as_deref()))
        .collect();
    assert_eq!(rows, expected);
}

async fn assert_matches(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    resource: Resource,
    predicate: &Predicate,
    expected: &[(&str, Option<&str>)],
) {
    let result = PgSearch::search(conn, viewer, resource, predicate, Page::default())
        .await
        .unwrap_or_else(|error| panic!("search {resource:?} for {predicate:?}: {error}"));
    assert_rows(&result, expected);
    assert_eq!(
        result.matches,
        i64::try_from(expected.len()).expect("fixture count")
    );
    assert!(!result.limited, "unexpected truncation for {predicate:?}");
}

async fn details(
    conn: &mut PgConnection,
    viewer: ProjectViewer,
    resource: Resource,
    predicate: &Predicate,
) -> Details {
    let result = PgSearch::search(
        conn,
        viewer,
        resource,
        predicate,
        Page {
            full_limit: Some(1),
            ..Page::default()
        },
    )
    .await
    .unwrap_or_else(|error| panic!("full {resource:?} search for {predicate:?}: {error}"));
    let [row]: [SearchRow; 1] = result.rows.try_into().expect("one full result");
    row.details
}

#[tokio::test]
async fn search_filters_live_visible_roots_before_counting_and_paging() {
    let (_db, mut conn) = fixture(&["ASecret", "BPublic", "CMetadata", "DArchive"]).await;
    seed(
        &mut conn,
        "INSERT INTO packages (project_id, name) SELECT id, 'sample' FROM projects;
         INSERT INTO packages (project_id, name, deleted_at)
         SELECT id, 'deleted-package', now() FROM projects WHERE name = 'BPublic';
         INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM projects;
         INSERT INTO flags (project_id, kind, state, position)
         SELECT id, CASE name WHEN 'ASecret' THEN 'access' ELSE 'sourceaccess' END, 'disable', 0
         FROM projects WHERE name IN ('ASecret', 'CMetadata');
         INSERT INTO users (login) VALUES ('reader'), ('member'), ('outsider');
         INSERT INTO groups (title) VALUES ('readers');
         INSERT INTO group_members (group_id, user_id)
         SELECT g.id, u.id FROM groups g, users u WHERE g.title = 'readers' AND u.login = 'member';
         INSERT INTO role_assignments (project_id, user_id, role)
         SELECT p.id, u.id, 'reader' FROM projects p, users u
         WHERE p.name = 'ASecret' AND u.login = 'reader';
         INSERT INTO role_assignments (project_id, group_id, role)
         SELECT p.id, g.id, 'reader' FROM projects p, groups g
         WHERE p.name = 'ASecret' AND g.title = 'readers';
         UPDATE projects SET deleted_at = now() WHERE name = 'DArchive';
         UPDATE projects SET devel_project_id = (SELECT id FROM projects WHERE name = 'ASecret')
         WHERE name = 'BPublic';
         INSERT INTO project_links (project_id, position, linked_project_id)
         SELECT id, 0, devel_project_id FROM projects WHERE name = 'BPublic';
         UPDATE packages SET devel_package_id = (
             SELECT k.id FROM packages k JOIN projects p ON p.id = k.project_id
             WHERE p.name = 'ASecret' AND k.name = 'sample'
         ) WHERE project_id = (SELECT id FROM projects WHERE name = 'BPublic') AND name = 'sample';
         INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
         SELECT origin.id, 'path', 0, target.id
         FROM repositories origin JOIN projects o ON o.id = origin.project_id,
              repositories target JOIN projects t ON t.id = target.project_id
         WHERE o.name = 'BPublic' AND t.name = 'ASecret';",
    )
    .await;

    let public_projects = [("BPublic", None), ("CMetadata", None)];
    let all_projects = [("ASecret", None), ("BPublic", None), ("CMetadata", None)];
    let (reader, member, outsider): (i64, i64, i64) = sqlx::query_as(
        "SELECT a.id, b.id, c.id FROM users a, users b, users c
         WHERE a.login = 'reader' AND b.login = 'member' AND c.login = 'outsider'",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("search viewer IDs");
    let member = ProjectViewer::User { user_id: member };
    for (viewer, expected) in [
        (ANONYMOUS, public_projects.as_slice()),
        (
            ProjectViewer::User { user_id: outsider },
            public_projects.as_slice(),
        ),
        (
            ProjectViewer::User { user_id: reader },
            all_projects.as_slice(),
        ),
        (member, all_projects.as_slice()),
        (ADMIN, all_projects.as_slice()),
    ] {
        assert_matches(
            &mut conn,
            viewer,
            Resource::Project,
            &Predicate::All,
            expected,
        )
        .await;
    }

    let first = Page {
        limit: Some(1),
        ..Page::default()
    };
    let result = PgSearch::search(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &Predicate::All,
        first,
    )
    .await
    .expect("first visible package page");
    assert_rows(&result, &[("sample", Some("BPublic"))]);
    assert_eq!(result.matches, 2);
    assert!(result.limited);

    let result = PgSearch::search(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &Predicate::All,
        Page { offset: 2, ..first },
    )
    .await
    .expect("page beyond final visible package");
    assert_rows(&result, &[]);
    assert_eq!(result.matches, 2, "offset cannot change the pre-page count");
    assert!(!result.limited);

    let complete = Page {
        full_limit: Some(2),
        ..Page::default()
    };
    let result = PgSearch::search(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &Predicate::All,
        complete,
    )
    .await
    .expect("anonymous complete result at cap");
    assert_rows(
        &result,
        &[("sample", Some("BPublic")), ("sample", Some("CMetadata"))],
    );
    let error = PgSearch::search(
        &mut conn,
        ADMIN,
        Resource::Package,
        &Predicate::All,
        Page {
            limit: Some(1),
            ..complete
        },
    )
    .await
    .expect_err("complete result over cap even when requested page is small");
    assert!(
        matches!(
            error,
            SearchError::TooManyResults {
                matches: 3,
                limit: 2
            }
        ),
        "{error:?}"
    );
    let invalid = PgSearch::search(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &Predicate::All,
        Page {
            limit: Some(0),
            ..Page::default()
        },
    )
    .await
    .expect_err("a zero limit is invalid");
    assert!(matches!(invalid, SearchError::InvalidPage), "{invalid:?}");

    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Repository,
        &Predicate::All,
        &[
            ("standard", Some("BPublic")),
            ("standard", Some("CMetadata")),
        ],
    )
    .await;
    for (resource, name, association) in [
        (Resource::Package, "sample", Association::Devel),
        (Resource::Repository, "standard", Association::Path),
    ] {
        let target = related(association, eq(Field::Project, "ASecret"));
        assert_matches(&mut conn, ANONYMOUS, resource, &target, &[]).await;
        assert_matches(
            &mut conn,
            member,
            resource,
            &target,
            &[(name, Some("BPublic"))],
        )
        .await;
        assert_matches(
            &mut conn,
            ANONYMOUS,
            resource,
            &Predicate::Not(Box::new(target)),
            &[(name, Some("BPublic")), (name, Some("CMetadata"))],
        )
        .await;
    }

    for (viewer, target) in [(ANONYMOUS, None), (member, Some("ASecret"))] {
        let Details::Project {
            devel_project,
            links,
            repositories,
            ..
        } = details(
            &mut conn,
            viewer,
            Resource::Project,
            &eq(Field::Name, "BPublic"),
        )
        .await
        else {
            panic!("full project details for {viewer:?}");
        };
        assert_eq!(devel_project.as_deref(), target, "{viewer:?}");
        assert!(
            links.iter().map(|link| link.project.as_str()).eq(target),
            "unexpected project links for {viewer:?}: {links:?}"
        );
        let [repository] = repositories.as_slice() else {
            panic!("expected the visible repository: {repositories:?}");
        };
        assert!(
            repository
                .targets
                .iter()
                .map(|dep| (
                    dep.kind.as_str(),
                    dep.project.as_str(),
                    dep.repository.as_str()
                ))
                .eq(target.map(|project| ("path", project, "standard"))),
            "unexpected repository targets for {viewer:?}: {repository:?}"
        );

        let package = Predicate::And(vec![
            eq(Field::Project, "BPublic"),
            eq(Field::Name, "sample"),
        ]);
        let Details::Package {
            devel_project,
            devel_package,
            ..
        } = details(&mut conn, viewer, Resource::Package, &package).await
        else {
            panic!("full package details for {viewer:?}");
        };
        assert_eq!(devel_project.as_deref(), target, "{viewer:?}");
        assert_eq!(
            devel_package.as_deref(),
            target.map(|_| "sample"),
            "{viewer:?}"
        );
    }

    seed(&mut conn, "DELETE FROM group_members").await;
    assert_matches(
        &mut conn,
        member,
        Resource::Project,
        &Predicate::All,
        &public_projects,
    )
    .await;
    let path = related(Association::Path, eq(Field::Project, "ASecret"));
    assert_matches(&mut conn, member, Resource::Repository, &path, &[]).await;
}

#[tokio::test]
async fn search_binds_principal_and_role_to_the_same_assignment_and_scope() {
    let (_db, mut conn) = fixture(&["AMatch", "BSplit"]).await;
    seed(
        &mut conn,
        "INSERT INTO users (login, realname, suspended_at)
         VALUES ('alice', 'Alice Example', NULL), ('bob', 'Bob Example', NULL),
                ('unassigned', 'No assignment', NULL), ('suspended', 'Alice Example', now());
         INSERT INTO groups (title) VALUES ('team'), ('other');
         INSERT INTO packages (project_id, name) SELECT id, 'probe' FROM projects;
         INSERT INTO role_assignments (project_id, package_id, user_id, role)
         SELECT p.id, k.id, u.id, a.role
         FROM (VALUES ('AMatch', NULL, 'alice', 'maintainer'),
                      ('AMatch', NULL, 'alice', 'reviewer'),
                      ('AMatch', 'probe', 'alice', 'reader'),
                      ('AMatch', 'probe', 'bob', 'maintainer'),
                      ('BSplit', NULL, 'alice', 'reader'),
                      ('BSplit', NULL, 'bob', 'maintainer'),
                      ('BSplit', 'probe', 'alice', 'maintainer')) a(project, package, login, role)
         JOIN projects p ON p.name = a.project
         JOIN users u ON u.login = a.login
         LEFT JOIN packages k ON k.project_id = p.id AND k.name = a.package;
         INSERT INTO role_assignments (project_id, group_id, role)
         SELECT p.id, g.id, a.role
         FROM (VALUES ('AMatch', 'team', 'maintainer'), ('BSplit', 'team', 'reader'),
                      ('BSplit', 'other', 'maintainer')) a(project, title, role)
         JOIN projects p ON p.name = a.project JOIN groups g ON g.title = a.title;",
    )
    .await;

    let person = related(
        Association::Person,
        Predicate::And(vec![
            eq(Field::UserId, "alice"),
            eq(Field::Role, "maintainer"),
        ]),
    );
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &person,
        &[("AMatch", None)],
    )
    .await;
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &person,
        &[("probe", Some("BSplit"))],
    )
    .await;
    let group = related(
        Association::Group,
        Predicate::And(vec![
            eq(Field::GroupId, "team"),
            eq(Field::Role, "maintainer"),
        ]),
    );
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &group,
        &[("AMatch", None)],
    )
    .await;

    let alice = related(Association::Person, eq(Field::UserId, "alice"));
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &alice,
        &[("AMatch", None), ("BSplit", None)],
    )
    .await;
    let people = Predicate::Or(vec![
        compare(Field::RealName, Comparison::Contains, "aLiCe"),
        eq(Field::Login, "unassigned"),
    ]);
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Person,
        &people,
        &[("alice", None), ("unassigned", None)],
    )
    .await;

    let Details::Project { roles, .. } =
        details(&mut conn, ANONYMOUS, Resource::Project, &person).await
    else {
        panic!("expected full project details for matching role");
    };
    let mut roles: Vec<_> = roles
        .iter()
        .map(|role| {
            (
                role.user.as_deref(),
                role.group.as_deref(),
                role.role.as_str(),
            )
        })
        .collect();
    roles.sort_unstable();
    assert_eq!(
        roles,
        [
            (None, Some("team"), "maintainer"),
            (Some("alice"), None, "maintainer"),
            (Some("alice"), None, "reviewer"),
        ],
        "full project details include each local assignment but not package assignments"
    );
}

#[tokio::test]
async fn attribute_search_uses_exact_scope_and_requires_an_instance() {
    let (_db, mut conn) = fixture(&["AProject", "BOther"]).await;
    seed(
        &mut conn,
        r#"INSERT INTO packages (project_id, name)
           SELECT p.id, f.pkg FROM (VALUES ('AProject', 'direct'), ('AProject', 'inherited'),
                                         ('BOther', 'binary'), ('BOther', 'other-namespace')) f(project, pkg)
           JOIN projects p ON p.name = f.project;
           INSERT INTO attribute_namespaces (name) VALUES ('OBS'), ('Other');
           INSERT INTO attribute_types (namespace_id, name, defaults)
           SELECT id, 'Marker', ARRAY['enabled'] FROM attribute_namespaces;
           INSERT INTO attribute_types (namespace_id, name, defaults)
           SELECT id, 'DefaultOnly', ARRAY['enabled'] FROM attribute_namespaces WHERE name = 'OBS';
           INSERT INTO attribute_instances (project_id, package_id, "binary", type_id)
           SELECT p.id, k.id, f.bin, t.id
           FROM (VALUES ('AProject', NULL, NULL, 'OBS'), ('AProject', 'direct', NULL, 'OBS'),
                        ('BOther', 'binary', 'probe.rpm', 'OBS'),
                        ('BOther', 'other-namespace', NULL, 'Other')) f(project, pkg, bin, ns)
           JOIN projects p ON p.name = f.project
           JOIN attribute_namespaces n ON n.name = f.ns
           JOIN attribute_types t ON t.namespace_id = n.id AND t.name = 'Marker'
           LEFT JOIN packages k ON k.project_id = p.id AND k.name = f.pkg;"#,
    )
    .await;

    // The instances are empty. Their existence, not a stored or default value, matches the name.
    let local = related(Association::Attribute, eq(Field::Name, "OBS:Marker"));
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &local,
        &[("AProject", None)],
    )
    .await;
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &local,
        &[("direct", Some("AProject"))],
    )
    .await;
    let project = related(Association::ProjectAttribute, eq(Field::Name, "OBS:Marker"));
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Package,
        &project,
        &[
            ("direct", Some("AProject")),
            ("inherited", Some("AProject")),
        ],
    )
    .await;
    let missing = related(Association::Attribute, eq(Field::Name, "OBS:DefaultOnly"));
    assert_matches(&mut conn, ANONYMOUS, Resource::Package, &missing, &[]).await;
}

#[tokio::test]
async fn xpath_text_is_literal_and_is_not_constrained_by_full_text_tokenization() {
    let (_db, mut conn) = fixture(&["ALiteral", "BWildcard", "CSlash", "DClose", "EHidden"]).await;
    seed(
        &mut conn,
        "UPDATE projects SET title = 'Qa%_ text', description = 'needle far from its haystack',
                             url = 'https://example.test'
         WHERE name = 'ALiteral';
         UPDATE projects SET title = 'QA%x text QAx_ text' WHERE name = 'BWildcard';
         UPDATE projects SET title = 'suffix ' || chr(92) WHERE name = 'CSlash';
         UPDATE projects SET title = 'suffix x' WHERE name = 'DClose';
         UPDATE projects SET description = 'needle haystack' WHERE name = 'EHidden';
         INSERT INTO flags (project_id, kind, state, position)
         SELECT id, 'access', 'disable', 0 FROM projects WHERE name = 'EHidden';",
    )
    .await;

    for (field, comparison, value, expected) in [
        (
            Field::Title,
            Comparison::Contains,
            "a%_",
            &[("ALiteral", None)][..],
        ),
        (
            Field::Title,
            Comparison::StartsWith,
            "qA%_",
            &[("ALiteral", None)][..],
        ),
        (
            Field::Title,
            Comparison::EndsWith,
            "\\",
            &[("CSlash", None)][..],
        ),
        (
            Field::Description,
            Comparison::Contains,
            "need",
            &[("ALiteral", None)][..],
        ),
        (
            Field::Description,
            Comparison::Contains,
            "needle haystack",
            &[][..],
        ),
        (Field::Name, Comparison::Eq, "aliteral", &[][..]),
        (
            Field::Name,
            Comparison::Eq,
            "ALiteral",
            &[("ALiteral", None)][..],
        ),
    ] {
        let predicate = compare(field, comparison, value);
        assert_matches(
            &mut conn,
            ANONYMOUS,
            Resource::Project,
            &predicate,
            expected,
        )
        .await;
    }
    assert_matches(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &Predicate::Exists(Field::Url),
        &[("ALiteral", None)],
    )
    .await;

    let fts = PgSearch::full_text(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        "needle haystack",
        Page::default(),
    )
    .await
    .expect("full text matches noncontiguous words without exposing hidden project");
    assert_rows(&fts, &[("ALiteral", None)]);
    assert_eq!(fts.matches, 1);
    let fts = PgSearch::full_text(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        "need",
        Page::default(),
    )
    .await
    .expect("full text searches for a lexeme, not a substring");
    assert_rows(&fts, &[]);
    assert_eq!(fts.matches, 0);

    let invalid = PgSearch::search(
        &mut conn,
        ANONYMOUS,
        Resource::Project,
        &eq(Field::Role, "reader"),
        Page::default(),
    )
    .await
    .expect_err("a role field outside a role association is not a project predicate");
    assert!(
        matches!(invalid, SearchError::InvalidPredicate),
        "{invalid:?}"
    );
}

fn text_across_fts_window(text: &str, bytes_before_boundary: usize) -> String {
    const OLD_WINDOW_BYTES: usize = 32 * 1024;
    const FILLER: &str = "filler,";
    let padding = OLD_WINDOW_BYTES - bytes_before_boundary;
    let mut description = String::with_capacity(padding + text.len());
    for _ in 0..padding / FILLER.len() {
        description.push_str(FILLER);
    }
    description.extend(std::iter::repeat_n(',', padding % FILLER.len()));
    description.push_str(text);
    description
}

#[tokio::test]
async fn full_text_preserves_native_tokens_at_window_boundaries() {
    let mut boundary = text_across_fts_window("needle", "ne".len());
    // Put the other AND term more than a window away from the crossing term.
    for _ in 0..5_000 {
        boundary.push_str(",filler");
    }
    boundary.push_str(",endmarker");
    // The old byte window ended one byte into é, not at a character boundary.
    let utf8 = text_across_fts_window("caféine,endmarker", "caf".len() + 1);
    let compound = text_across_fts_window("rain-shadow", "rain-".len());
    let oversized = text_across_fts_window(&format!("{}phantomsuffix", "x".repeat(2048)), 2048);
    let markup = text_across_fts_window(
        r#"<test safe="a" masked="ghostword">tagcontents</test>"#,
        r#"<test safe="a" "#.len(),
    );

    let documents = [
        ("ASingle", "needle"),
        ("BBoundary", boundary.as_str()),
        ("CRepeat", "needle needle"),
        ("DUtf8", utf8.as_str()),
        ("ECompound", compound.as_str()),
        ("FOversized", oversized.as_str()),
        ("GMarkup", markup.as_str()),
    ];
    let names = documents.map(|(name, _)| name);
    let (_db, mut conn) = fixture(&names).await;
    for (name, description) in documents {
        sqlx::query(
            "WITH updated AS (
                 UPDATE projects SET title = 'search title', description = $2
                 WHERE name = $1 RETURNING id, name, title, description
             )
             INSERT INTO packages (project_id, name, title, description)
             SELECT id, name, title, description FROM updated",
        )
        .bind(name)
        .bind(description)
        .execute(&mut *conn)
        .await
        .expect("seed identical project and package search documents");
    }

    let baselines = sqlx::query_as::<_, (String, String, Vec<String>, Vec<String>, f32, f32)>(
        "WITH docs AS (
             SELECT 'project' AS kind, name, title, description FROM projects
             UNION ALL
             SELECT 'package', name, title, description FROM packages
         ), inputs AS (
             SELECT kind, name, name || ' ' || title || ' ' || description AS document FROM docs
         )
         SELECT kind, name, search_lexemes(document), tsvector_to_array(native),
                (SELECT sum(ts_rank(v, term)) FROM search_vectors(document) v),
                ts_rank(native, term)
         FROM inputs
         CROSS JOIN LATERAL (
             SELECT to_tsvector('pg_catalog.simple', document) AS native,
                    plainto_tsquery('pg_catalog.simple', 'needle') AS term
         ) baseline",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("compare segmented search with PostgreSQL parsing the full document");
    for (kind, name, mut lexemes, mut native_lexemes, rank, native_rank) in baselines {
        lexemes.sort_unstable();
        lexemes.dedup();
        native_lexemes.sort_unstable();
        assert_eq!(lexemes, native_lexemes, "{kind} {name} lexemes");
        assert_eq!(rank, native_rank, "{kind} {name} single-term rank");
    }

    for resource in [Resource::Project, Resource::Package] {
        let identity = |name| (name, (resource == Resource::Package).then_some(name));
        for (query, expected) in [
            // A genuine repeat outranks either single occurrence; the singles tie by rank.
            ("needle", &["CRepeat", "ASingle", "BBoundary"][..]),
            ("ne", &[]),
            ("edle", &[]),
            ("needle endmarker", &["BBoundary"]),
            ("caféine", &["DUtf8"]),
            ("rain-shadow", &["ECompound"]),
            ("rain", &["ECompound"]),
            ("shadow", &["ECompound"]),
            ("phantomsuffix", &[]),
            ("tagcontents", &["GMarkup"]),
            ("ghostword", &[]),
        ] {
            let result =
                PgSearch::full_text(&mut conn, ANONYMOUS, resource, query, Page::default())
                    .await
                    .unwrap_or_else(|error| panic!("{resource:?} full text {query:?}: {error}"));
            let expected: Vec<_> = expected.iter().copied().map(identity).collect();
            assert_rows(&result, &expected);
            assert_eq!(
                result.matches,
                i64::try_from(expected.len()).expect("fixture count"),
                "{resource:?} for {query:?}"
            );
        }
        assert_matches(
            &mut conn,
            ANONYMOUS,
            resource,
            &compare(Field::Description, Comparison::Contains, "nEeDlE,FiLl"),
            &[identity("BBoundary")],
        )
        .await;
    }
}
