use std::num::NonZeroU32;

use axum::{
    body::Body,
    http::{Method, StatusCode},
};
use obsr_config::components::OwnerSearchLimits;
use roxmltree::{Document, Node};

use super::{
    ADMIN, API_XML, BOB, SourceApi, TestResponse, child, children, collection, define, form, get,
    identify, post_form,
    published::{binary, package_id, repository_id, serve, stage},
    put, set_attribute,
};

const OWNER: &str = "/search/owner";
const MISSING: &str = "/search/missing_owner";
const ROOT_MARKER: (&str, &str) = ("attribute", "SearchOwner:Root");
const LINKED_BINARY: (&str, &str) = ("binary", "sample-binary");
const LINKED_ROOT: (&str, &str) = ("project", "Publisher");

async fn define_owner_marker(api: &SourceApi) {
    put(
        api,
        "/attribute/SearchOwner/_meta",
        r#"<namespace name="SearchOwner"/>"#,
    )
    .await;
    define(api, "SearchOwner", "Root", "").await;
}

fn scope<'a>(node: Node<'a, '_>) -> (&'a str, &'a str, Option<&'a str>) {
    (
        node.attribute("rootproject").expect("owner rootproject"),
        node.attribute("project").expect("owner project"),
        node.attribute("package"),
    )
}

fn assert_owner(
    response: &TestResponse,
    expected_scope: (&str, &str, Option<&str>),
    expected_principals: &[(&str, &str, &str)],
) {
    let document = collection(response, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), None);
    let owner = child(root, "owner");
    assert_eq!(children(root, "owner").count(), 1, "{}", response.text());
    assert_eq!(scope(owner), expected_scope);
    let mut principals: Vec<_> = owner
        .children()
        .filter(Node::is_element)
        .map(|node| {
            (
                node.tag_name().name(),
                node.attribute("name").expect("owner principal name"),
                node.attribute("role").expect("owner role"),
            )
        })
        .collect();
    principals.sort_unstable();
    assert_eq!(principals, expected_principals, "{}", response.text());
}

fn assert_principal_owners(response: &TestResponse, expected: &[(&str, &str, Option<&str>)]) {
    let document = collection(response, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), None);
    let result: Vec<_> = root
        .children()
        .filter(Node::is_element)
        .map(|node| {
            assert!(node.has_tag_name("owner"));
            assert!(!node.has_children());
            scope(node)
        })
        .collect();
    assert_eq!(result, expected, "{}", response.text());
}

fn assert_missing_owners(response: &TestResponse, expected: &[(&str, &str, Option<&str>)]) {
    let document = collection(response, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), None);
    let result: Vec<_> = root
        .children()
        .filter(Node::is_element)
        .map(|node| {
            assert!(node.has_tag_name("missing_owner"));
            assert!(!node.has_children());
            scope(node)
        })
        .collect();
    assert_eq!(result, expected, "{}", response.text());
}

async fn get_with_search_limits(
    api: &SourceApi,
    path: &str,
    params: &[(&str, &str)],
    configure: impl FnOnce(&mut OwnerSearchLimits),
) -> TestResponse {
    // Keep exactly the same fixture behind the stricter replica.
    let mut config = api.trigger_config(None);
    configure(&mut config.api.owner_search);
    let router = api.replica(&config).router();
    let uri = format!("{path}?{}", form(params));
    SourceApi::call_on(&router, Method::GET, &uri, Some(BOB), "").await
}

async fn assert_budget_exhausted(
    api: &SourceApi,
    path: &str,
    params: &[(&str, &str)],
    key: &str,
    configure: impl FnOnce(&mut OwnerSearchLimits),
) {
    let response = get_with_search_limits(api, path, params, configure).await;
    response.assert_error(
        StatusCode::FORBIDDEN,
        "search_results_exceed_configured_limit",
    );
    let document = Document::parse(response.text()).expect("XML search budget error");
    let summary = child(document.root_element(), "summary");
    assert!(
        summary.text().is_some_and(|text| text.contains(key)),
        "expected summary to name {key}: {}",
        response.text()
    );
}

#[tokio::test]
async fn owner_search_rejects_incomplete_role_facts() {
    let api = SourceApi::start_with(|config| {
        config.api.owner_search.max_fact_rows = NonZeroU32::new(3).expect("positive fact budget");
    })
    .await;
    identify(&api).await;
    put(&api, "/source/RoleFacts/_meta", "<project/>").await;
    // Replace the project metadata after creation to remove the creator's role.
    put(&api, "/source/RoleFacts/_meta", "<project/>").await;
    put(
        &api,
        "/source/RoleFacts/pkg/_meta",
        r#"<package><person userid="admin" role="maintainer"/>
           <person userid="alice" role="maintainer"/>
           <person userid="bob" role="maintainer"/></package>"#,
    )
    .await;

    let params = [
        ("project", "RoleFacts"),
        ("package", "pkg"),
        ("filter", "maintainer"),
    ];
    assert_owner(
        &get(&api, BOB, OWNER, &params).await,
        ("", "RoleFacts", Some("pkg")),
        &[
            ("person", "admin", "maintainer"),
            ("person", "alice", "maintainer"),
            ("person", "bob", "maintainer"),
        ],
    );
    assert_budget_exhausted(&api, OWNER, &params, "max_fact_rows", |limits| {
        limits.max_fact_rows = NonZeroU32::new(2).expect("positive fact budget");
    })
    .await;
    api.close().await;
}

#[tokio::test]
async fn principal_owner_search_pages_shared_links_and_enforces_budgets() {
    let api = SourceApi::start_with(|config| {
        // A and B each visit S; each principal has one role on p and two on q.
        config.api.owner_search.max_projects = NonZeroU32::new(4).expect("positive project budget");
        config.api.owner_search.max_fact_rows = NonZeroU32::new(3).expect("positive fact budget");
    })
    .await;
    identify(&api).await;
    define_owner_marker(&api).await;
    let linked_root = r#"<project><link project="S"/></project>"#;
    for (path, meta) in [
        ("/source/S/_meta", "<project/>"),
        ("/source/B/_meta", linked_root),
        ("/source/A/_meta", linked_root),
        (
            "/source/S/q/_meta",
            r#"<package><person userid="alice" role="maintainer"/>
               <person userid="alice" role="bugowner"/>
               <group groupid="release_team" role="maintainer"/>
               <group groupid="release_team" role="bugowner"/></package>"#,
        ),
        (
            "/source/S/p/_meta",
            r#"<package><person userid="alice" role="maintainer"/>
               <group groupid="release_team" role="maintainer"/></package>"#,
        ),
    ] {
        put(&api, path, meta).await;
    }
    set_attribute(&api, "/source/B", "SearchOwner", "Root", "").await;
    set_attribute(
        &api,
        "/source/A",
        "SearchOwner",
        "Root",
        "<value>BugownerOnly</value>",
    )
    .await;

    let all = [
        ("A", "S", Some("p")),
        ("A", "S", Some("q")),
        ("B", "S", Some("p")),
        ("B", "S", Some("q")),
    ];
    let both_roles = ("filter", "maintainer,bugowner");
    for principal in [("user", "alice"), ("group", "release_team")] {
        for (offset, limit, expected) in [
            ("0", "4", &all[..]),
            ("1", "2", &all[1..3]),
            ("2", "1", &all[2..3]),
            ("5", "1", &[]),
            ("1", "0", &all[1..]),
            ("1", "-1", &all[1..]),
        ] {
            let params = [
                ROOT_MARKER,
                principal,
                both_roles,
                ("offset", offset),
                ("limit", limit),
            ];
            assert_principal_owners(&get(&api, BOB, OWNER, &params).await, expected);
        }
        let no_limit = [ROOT_MARKER, principal, both_roles, ("offset", "1")];
        assert_principal_owners(&get(&api, BOB, OWNER, &no_limit).await, &all[1..]);

        // A/p fails A's default role filter and must not consume the offset.
        let filtered = [ROOT_MARKER, principal, ("offset", "1"), ("limit", "1")];
        assert_owner(&get(&api, BOB, OWNER, &filtered).await, all[2], &[]);

        let first = [ROOT_MARKER, principal, both_roles, ("limit", "1")];
        assert_owner(&get(&api, BOB, OWNER, &first).await, all[0], &[]);
        assert_budget_exhausted(&api, OWNER, &first, "max_projects", |limits| {
            limits.max_projects = NonZeroU32::new(3).expect("positive project budget");
        })
        .await;
        assert_budget_exhausted(&api, OWNER, &first, "max_fact_rows", |limits| {
            limits.max_fact_rows = NonZeroU32::new(2).expect("positive fact budget");
        })
        .await;
    }
    api.close().await;
}

#[tokio::test]
async fn missing_owner_search_counts_the_root_and_two_linked_projects() {
    let api = SourceApi::start_with(|config| {
        config.api.owner_search.max_projects = NonZeroU32::new(3).expect("positive project budget");
    })
    .await;
    for (project, meta, package) in [
        ("Deep", "<project/>", "deep"),
        (
            "Middle",
            r#"<project><link project="Deep"/></project>"#,
            "middle",
        ),
        (
            "Root",
            r#"<project><link project="Middle"/></project>"#,
            "root",
        ),
    ] {
        let path = format!("/source/{project}/_meta");
        put(&api, &path, meta).await;
        // The implicit creator assignment would otherwise make these packages owned.
        put(&api, &path, meta).await;
        put(
            &api,
            &format!("/source/{project}/{package}/_meta"),
            "<package/>",
        )
        .await;
    }

    let params = [("project", "Root"), ("filter", "maintainer")];
    assert_missing_owners(
        &get(&api, BOB, MISSING, &params).await,
        &[
            ("Root", "Deep", Some("deep")),
            ("Root", "Middle", Some("middle")),
            ("Root", "Root", Some("root")),
        ],
    );
    assert_budget_exhausted(&api, MISSING, &params, "max_projects", |limits| {
        limits.max_projects = NonZeroU32::new(2).expect("positive project budget");
    })
    .await;
    api.close().await;
}

#[tokio::test]
async fn missing_owner_search_charges_linked_package_names_even_when_they_suppress_output() {
    let api = SourceApi::start_with(|config| {
        config.api.owner_search.max_fact_rows = NonZeroU32::new(3).expect("positive fact budget");
    })
    .await;
    identify(&api).await;
    let root_meta = r#"<project><link project="Maintained"/></project>"#;
    for (path, meta) in [
        ("/source/Maintained/_meta", "<project/>"),
        (
            "/source/Maintained/shared/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        ("/source/NamesRoot/_meta", root_meta),
        ("/source/NamesRoot/_meta", root_meta),
        ("/source/NamesRoot/shared/_meta", "<package/>"),
    ] {
        put(&api, path, meta).await;
    }

    // One missing row and two live names are read; the linked maintainer suppresses the result.
    let params = [("project", "NamesRoot"), ("filter", "maintainer")];
    assert_missing_owners(&get(&api, BOB, MISSING, &params).await, &[]);
    assert_budget_exhausted(&api, MISSING, &params, "max_fact_rows", |limits| {
        limits.max_fact_rows = NonZeroU32::new(2).expect("positive fact budget");
    })
    .await;
    api.close().await;
}

#[tokio::test]
async fn owner_search_uses_published_producers_role_policy_and_container_fallback() {
    let api = SourceApi::start().await;
    identify(&api).await;
    define_owner_marker(&api).await;
    for (path, meta) in [
        (
            "/source/BinaryRoot/_meta",
            r#"<project><person userid="bob" role="maintainer"/>
              <repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Devel/_meta", "<project/>"),
        (
            "/source/Devel/target/_meta",
            r#"<package><person userid="bob" role="maintainer"/></package>"#,
        ),
        (
            "/source/BinaryRoot/producer/_meta",
            r#"<package><devel project="Devel" package="target"/>
              <person userid="alice" role="maintainer"/><person userid="admin" role="maintainer"/>
              <group groupid="release_team" role="bugowner"/></package>"#,
        ),
        ("/source/BinaryRoot/fallback/_meta", "<package/>"),
        (
            "/source/Parent/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        ),
        ("/source/Parent:Leaf/_meta", "<project/>"),
        ("/source/Parent:Leaf/unassigned/_meta", "<package/>"),
    ] {
        put(&api, path, meta).await;
    }
    // Remove the implicit creator assignment so the leaf exercises parent fallback.
    put(&api, "/source/Parent:Leaf/_meta", "<project/>").await;
    set_attribute(
        &api,
        "/source/BinaryRoot",
        "SearchOwner",
        "Root",
        "<value>BugownerOnly</value>",
    )
    .await;
    let repository = repository_id(&api, "BinaryRoot").await;
    let producer = package_id(&api, "BinaryRoot", "producer").await;
    let fallback = package_id(&api, "BinaryRoot", "fallback").await;
    let snapshot = stage(
        &api,
        repository,
        "owners",
        &[
            binary(
                producer,
                "owned-binary",
                "owned-binary.rpm",
                "1",
                "1-1",
                &[1],
            ),
            binary(
                fallback,
                "fallback-binary",
                "fallback-binary.rpm",
                "1",
                "1-1",
                &[1],
            ),
        ],
    )
    .await;
    let lookup = ("binary", "owned-binary");
    let response = get(&api, BOB, OWNER, &[lookup, ROOT_MARKER]).await;
    let document = collection(&response, API_XML);
    assert_eq!(
        document
            .root_element()
            .children()
            .filter(Node::is_element)
            .count(),
        0
    );

    serve(&api, snapshot).await;
    assert_owner(
        &get(&api, BOB, OWNER, &[lookup, ROOT_MARKER]).await,
        ("BinaryRoot", "BinaryRoot", Some("producer")),
        &[("group", "release_team", "bugowner")],
    );
    assert_owner(
        &post_form(
            &api,
            BOB,
            OWNER,
            &[
                lookup,
                ROOT_MARKER,
                ("devel", "0"),
                ("filter", "maintainer,bugowner"),
            ],
        )
        .await,
        ("BinaryRoot", "BinaryRoot", Some("producer")),
        &[
            ("group", "release_team", "bugowner"),
            ("person", "admin", "maintainer"),
            ("person", "alice", "maintainer"),
        ],
    );
    assert_owner(
        &get(
            &api,
            BOB,
            OWNER,
            &[
                lookup,
                ROOT_MARKER,
                ("devel", "1"),
                ("filter", "maintainer"),
            ],
        )
        .await,
        ("BinaryRoot", "Devel", Some("target")),
        &[("person", "bob", "maintainer")],
    );
    assert_owner(
        &get(
            &api,
            BOB,
            OWNER,
            &[
                ("binary", "fallback-binary"),
                ("project", "BinaryRoot"),
                ("filter", "maintainer"),
            ],
        )
        .await,
        ("BinaryRoot", "BinaryRoot", None),
        &[
            ("person", "admin", "maintainer"),
            ("person", "bob", "maintainer"),
        ],
    );
    assert_owner(
        &get(
            &api,
            BOB,
            OWNER,
            &[
                ("project", "Parent:Leaf"),
                ("package", "unassigned"),
                ROOT_MARKER,
            ],
        )
        .await,
        ("", "Parent", None),
        &[
            ("person", "admin", "maintainer"),
            ("person", "alice", "maintainer"),
        ],
    );
    get(&api, BOB, OWNER, &[])
        .await
        .assert_error(StatusCode::BAD_REQUEST, "no_binary");
    put(
        &api,
        "/source/LinkedRoot/_meta",
        r#"<project><link project="BinaryRoot"/></project>"#,
    )
    .await;
    set_attribute(&api, "/source/LinkedRoot", "SearchOwner", "Root", "").await;
    let response = get(&api, BOB, OWNER, &[lookup, ROOT_MARKER]).await;
    let document = collection(&response, API_XML);
    let scopes: Vec<_> = children(document.root_element(), "owner")
        .map(scope)
        .collect();
    assert_eq!(
        scopes,
        [
            ("BinaryRoot", "BinaryRoot", Some("producer")),
            ("LinkedRoot", "Devel", Some("target")),
        ],
        "each marked root gets its own default result"
    );
    api.close().await;
}

async fn publish_linked_binary(api: &SourceApi, linked_meta: impl Into<Body>) {
    identify(api).await;
    let producer_meta = r#"<project><link project="Linked"/></project>"#;
    for (path, meta) in [
        (
            "/source/Publisher/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Linked/_meta", "<project/>"),
        ("/source/Producer/_meta", producer_meta),
        (
            "/source/Publisher/sample/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        ("/source/Producer/sample/_meta", "<package/>"),
    ] {
        put(api, path, meta).await;
    }
    put(api, "/source/Linked/sample/_meta", linked_meta).await;
    // Remove the implicit creator assignment without dropping the project link.
    put(api, "/source/Producer/_meta", producer_meta).await;
    let repository = repository_id(api, "Publisher").await;
    let producer = package_id(api, "Producer", "sample").await;
    let snapshot = stage(
        api,
        repository,
        "cross-project",
        &[binary(
            producer,
            "sample-binary",
            "sample-binary.rpm",
            "1",
            "1-1",
            &[1],
        )],
    )
    .await;
    serve(api, snapshot).await;
}

#[tokio::test]
async fn binary_owner_search_uses_and_bounds_the_roleless_producers_project_links() {
    let api = SourceApi::start_with(|config| {
        config.api.owner_search.max_package_lookups =
            NonZeroU32::new(2).expect("positive lookup budget");
    })
    .await;
    publish_linked_binary(
        &api,
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await;
    assert_owner(
        &get(
            &api,
            BOB,
            OWNER,
            &[LINKED_BINARY, LINKED_ROOT, ("filter", ""), ("limit", "-1")],
        )
        .await,
        ("Publisher", "Producer", Some("sample")),
        &[],
    );
    // Isolate checking the linked package and rechecking its owner scope from development reads.
    let params = [
        LINKED_BINARY,
        LINKED_ROOT,
        ("filter", "maintainer"),
        ("devel", "0"),
    ];
    assert_owner(
        &get(&api, BOB, OWNER, &params).await,
        ("Publisher", "Linked", Some("sample")),
        &[("person", "bob", "maintainer")],
    );
    assert_budget_exhausted(&api, OWNER, &params, "max_package_lookups", |limits| {
        limits.max_package_lookups = NonZeroU32::MIN;
    })
    .await;
    api.close().await;
}

async fn assert_linked_owner(
    api: &SourceApi,
    token: &str,
    project: &str,
    package: &str,
    maintainer: &str,
) {
    let params = [LINKED_BINARY, LINKED_ROOT, ("filter", "maintainer")];
    assert_owner(
        &get(api, token, OWNER, &params).await,
        ("Publisher", project, Some(package)),
        &[("person", maintainer, "maintainer")],
    );
}

#[tokio::test]
async fn binary_owner_search_distinguishes_linked_development_stops_from_aborts() {
    const STARTER: &str = r#"<person userid="admin" role="maintainer"/>"#;
    const TERMINAL_META: &str = "/source/LinkedEnd/terminal/_meta";
    const FALLBACK_PROJECT_META: &str = "/source/LinkedFallback/_meta";

    let api = SourceApi::start().await;
    publish_linked_binary(&api, format!("<package>{STARTER}</package>")).await;
    for (path, meta) in [
        ("/source/LinkedEmpty/_meta", "<project/>"),
        ("/source/LinkedEnd/_meta", "<project/>"),
        (FALLBACK_PROJECT_META, "<project/>"),
        (
            TERMINAL_META,
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        (
            "/source/LinkedFallback/middle/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        (
            "/source/LinkedMiddle/_meta",
            r#"<project><devel project="LinkedFallback"/></project>"#,
        ),
        (
            "/source/LinkedMiddle/middle/_meta",
            r#"<package><devel project="LinkedEnd" package="terminal"/>
               <person userid="bob" role="maintainer"/></package>"#,
        ),
    ] {
        put(&api, path, meta).await;
    }
    put(
        &api,
        "/source/Linked/sample/_meta",
        format!(r#"<package><devel project="LinkedMiddle" package="middle"/>{STARTER}</package>"#),
    )
    .await;
    assert_linked_owner(&api, BOB, "LinkedEnd", "terminal", "alice").await;

    put(
        &api,
        TERMINAL_META,
        r#"<package><person userid="alice" role="maintainer"/>
           <sourceaccess><disable/></sourceaccess></package>"#,
    )
    .await;
    assert_linked_owner(&api, BOB, "LinkedMiddle", "middle", "bob").await;
    assert_linked_owner(&api, ADMIN, "LinkedEnd", "terminal", "alice").await;

    let hidden = "<project><access><disable/></access></project>";
    put(&api, "/source/LinkedEnd/_meta", hidden).await;
    assert_linked_owner(&api, BOB, "LinkedFallback", "middle", "alice").await;

    put(&api, "/source/LinkedEnd/_meta", "<project/>").await;
    // Preserve the incoming edge to model a retired explicit target.
    sqlx::query(
        "UPDATE packages SET deleted_at = now()
         WHERE name = 'terminal' AND project_id = (SELECT id FROM projects WHERE name = 'LinkedEnd')",
    )
    .execute(api.db().pool())
    .await
    .expect("retire the explicit development target");
    assert_linked_owner(&api, BOB, "LinkedFallback", "middle", "alice").await;

    put(&api, FALLBACK_PROJECT_META, hidden).await;
    assert_linked_owner(&api, BOB, "LinkedMiddle", "middle", "bob").await;

    put(&api, FALLBACK_PROJECT_META, "<project/>").await;
    put(
        &api,
        "/source/LinkedFallback/middle/_meta",
        r#"<package><person userid="alice" role="maintainer"/>
           <sourceaccess><disable/></sourceaccess></package>"#,
    )
    .await;
    assert_linked_owner(&api, BOB, "LinkedMiddle", "middle", "bob").await;

    sqlx::query("UPDATE projects SET deleted_at = now() WHERE name = 'LinkedFallback'")
        .execute(api.db().pool())
        .await
        .expect("retire the project-level target without detaching its edge");
    assert_linked_owner(&api, BOB, "LinkedMiddle", "middle", "bob").await;

    put(
        &api,
        "/source/LinkedMiddle/_meta",
        r#"<project><devel project="LinkedEmpty"/></project>"#,
    )
    .await;
    // A visible fallback with no matching package invalidates the whole walk, not just its last hop.
    assert_linked_owner(&api, BOB, "Linked", "sample", "admin").await;
    api.close().await;
}

#[tokio::test]
async fn binary_owner_search_aborts_linked_development_cycles_and_hops_beyond_64() {
    let api = SourceApi::start().await;
    publish_linked_binary(
        &api,
        r#"<package><person userid="admin" role="maintainer"/></package>"#,
    )
    .await;
    sqlx::raw_sql(
        r"
        INSERT INTO packages (project_id, name)
        SELECT p.id, 'walk-' || hop FROM projects p, generate_series(1, 65) AS hops(hop)
         WHERE p.name = 'Linked';
        UPDATE packages source SET devel_package_id = target.id
          FROM projects p, packages target, generate_series(0, 63) AS hops(hop)
         WHERE p.name = 'Linked' AND source.project_id = p.id AND target.project_id = p.id
           AND source.name = (CASE WHEN hop = 0 THEN 'sample' ELSE 'walk-' || hop END)
           AND target.name = 'walk-' || (hop + 1);
        ",
    )
    .execute(api.db().pool())
    .await
    .expect("seed a linked chain with 64 edges");
    for (path, maintainer) in [
        ("/source/Linked/walk-64/_meta", "alice"),
        ("/source/Linked/walk-65/_meta", "bob"),
    ] {
        put(
            &api,
            path,
            format!(r#"<package><person userid="{maintainer}" role="maintainer"/></package>"#),
        )
        .await;
    }
    assert_linked_owner(&api, BOB, "Linked", "walk-64", "alice").await;

    put(
        &api,
        "/source/Linked/walk-64/_meta",
        r#"<package><devel project="Linked" package="walk-65"/>
           <person userid="alice" role="maintainer"/></package>"#,
    )
    .await;
    assert_linked_owner(&api, BOB, "Linked", "sample", "admin").await;

    put(
        &api,
        "/source/Linked/walk-2/_meta",
        r#"<package><devel project="Linked" package="walk-1"/>
           <person userid="bob" role="maintainer"/></package>"#,
    )
    .await;
    // Two nodes repeat long before a traversal without cycle detection could hit the hop cap.
    let params = [LINKED_BINARY, LINKED_ROOT, ("filter", "maintainer")];
    let response = get_with_search_limits(&api, OWNER, &params, |limits| {
        limits.max_package_lookups = NonZeroU32::new(10).expect("positive lookup budget");
    })
    .await;
    assert_owner(
        &response,
        ("Publisher", "Linked", Some("sample")),
        &[("person", "admin", "maintainer")],
    );
    api.close().await;
}

#[tokio::test]
async fn binary_owner_search_uses_only_the_last_readable_development_package() {
    let api = SourceApi::start().await;
    identify(&api).await;
    for (path, meta) in [
        (
            "/source/ChainOrigin/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/ChainMiddle/_meta", "<project/>"),
        ("/source/ChainEnd/_meta", "<project/>"),
        ("/source/ChainEnd/terminal/_meta", "<package/>"),
        (
            "/source/ChainMiddle/middle/_meta",
            r#"<package><devel project="ChainEnd" package="terminal"/>
              <person userid="bob" role="maintainer"/></package>"#,
        ),
        (
            "/source/ChainOrigin/start/_meta",
            r#"<package><devel project="ChainMiddle" package="middle"/>
              <person userid="alice" role="maintainer"/></package>"#,
        ),
    ] {
        put(&api, path, meta).await;
    }
    // The terminal must have neither package nor project assignments.
    put(&api, "/source/ChainEnd/_meta", "<project/>").await;
    let repository = repository_id(&api, "ChainOrigin").await;
    let producer = package_id(&api, "ChainOrigin", "start").await;
    let snapshot = stage(
        &api,
        repository,
        "development-chain",
        &[binary(
            producer,
            "chain-binary",
            "chain-binary.rpm",
            "1",
            "1-1",
            &[1],
        )],
    )
    .await;
    serve(&api, snapshot).await;

    let lookup = ("binary", "chain-binary");
    let root = ("project", "ChainOrigin");
    let middle = ("ChainOrigin", "ChainMiddle", Some("middle"));
    let terminal = ("ChainOrigin", "ChainEnd", Some("terminal"));
    let maintained = [lookup, root, ("filter", "maintainer")];
    let bare = [lookup, root, ("filter", "")];
    assert_owner(&get(&api, BOB, OWNER, &bare).await, terminal, &[]);
    // A readable but unowned terminal still ends the walk; maintainer lookup falls back to the producer.
    assert_owner(
        &get(&api, BOB, OWNER, &maintained).await,
        ("ChainOrigin", "ChainOrigin", Some("start")),
        &[("person", "alice", "maintainer")],
    );

    put(
        &api,
        "/source/ChainEnd/terminal/_meta",
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await;
    assert_owner(
        &get(&api, BOB, OWNER, &maintained).await,
        middle,
        &[("person", "bob", "maintainer")],
    );
    assert_owner(&get(&api, BOB, OWNER, &bare).await, middle, &[]);
    assert_owner(&get(&api, ADMIN, OWNER, &bare).await, terminal, &[]);
    api.close().await;
}

#[tokio::test]
async fn missing_owner_search_uses_only_visible_marked_projects_and_active_roles() {
    let api = SourceApi::start().await;
    identify(&api).await;
    define_owner_marker(&api).await;
    let secret = "<project><access><disable/></access></project>";
    for (path, meta) in [
        ("/source/AMissingSecret/_meta", secret),
        ("/source/AMissingSecret/secret/_meta", "<package/>"),
        ("/source/BMissing/_meta", "<project/>"),
        (
            "/source/BMissing/group-owned/_meta",
            r#"<package><group groupid="release_team" role="maintainer"/></package>"#,
        ),
        (
            "/source/BMissing/reviewed/_meta",
            r#"<package><person userid="alice" role="reviewer"/></package>"#,
        ),
        (
            "/source/BMissing/user-owned/_meta",
            r#"<package><person userid="alice" role="bugowner"/></package>"#,
        ),
        ("/source/CUnmarked/_meta", "<project/>"),
        ("/source/CUnmarked/ignored/_meta", "<package/>"),
    ] {
        put(&api, path, meta).await;
    }
    // Creating a project grants its creator maintainer. Replace the project
    // metadata so these fixtures test only the package-level assignments.
    put(&api, "/source/AMissingSecret/_meta", secret).await;
    put(&api, "/source/BMissing/_meta", "<project/>").await;
    set_attribute(&api, "/source/AMissingSecret", "SearchOwner", "Root", "").await;
    set_attribute(
        &api,
        "/source/BMissing",
        "SearchOwner",
        "Root",
        "<value>BugownerOnly</value>",
    )
    .await;

    for (token, params, expected) in [
        (
            BOB,
            &[ROOT_MARKER][..],
            &[
                ("BMissing", "BMissing", Some("group-owned")),
                ("BMissing", "BMissing", Some("reviewed")),
            ][..],
        ),
        (
            BOB,
            &[ROOT_MARKER, ("filter", "maintainer,bugowner")],
            &[("BMissing", "BMissing", Some("reviewed"))],
        ),
        (
            ADMIN,
            &[ROOT_MARKER, ("filter", "maintainer,bugowner")],
            &[
                ("AMissingSecret", "AMissingSecret", Some("secret")),
                ("BMissing", "BMissing", Some("reviewed")),
            ],
        ),
    ] {
        assert_missing_owners(&get(&api, token, MISSING, params).await, expected);
    }
    api.close().await;
}
