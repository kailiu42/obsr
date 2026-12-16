#[path = "support/source.rs"]
pub mod support;

#[path = "search/owner.rs"]
mod owner;
#[path = "search/published.rs"]
mod published;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use roxmltree::{Document, Node};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use url::form_urlencoded;

const PROJECT_ID: &str = "/search/project/id";
const PACKAGE_ID: &str = "/search/package/id";
const REPOSITORY_ID: &str = "/search/repository/id";
const API_XML: &str = "application/xml; charset=utf-8";

fn form(params: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().copied())
        .finish()
}

async fn get(api: &SourceApi, token: &str, path: &str, params: &[(&str, &str)]) -> TestResponse {
    let uri = format!("{path}?{}", form(params));
    api.call(Method::GET, &uri, Some(token), "").await
}

async fn post_form(
    api: &SourceApi,
    token: &str,
    path: &str,
    params: &[(&str, &str)],
) -> TestResponse {
    api.send(
        Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form(params)))
            .expect("search form request"),
    )
    .await
}

async fn put(api: &SourceApi, path: &str, body: impl Into<Body>) {
    api.call(Method::PUT, path, Some(ADMIN), body)
        .await
        .assert_ok();
}

async fn identify(api: &SourceApi) {
    for token in [ALICE, BOB] {
        get(api, token, "/source", &[])
            .await
            .assert_status(StatusCode::OK);
    }
}

async fn define(api: &SourceApi, namespace: &str, name: &str, contents: &str) {
    put(
        api,
        &format!("/attribute/{namespace}/{name}/_meta"),
        format!(r#"<definition namespace="{namespace}" name="{name}">{contents}</definition>"#),
    )
    .await;
}

async fn set_attribute(api: &SourceApi, path: &str, namespace: &str, name: &str, contents: &str) {
    api.call(
        Method::POST,
        &format!("{path}/_attribute/{namespace}:{name}"),
        Some(ADMIN),
        format!(r#"<attributes><attribute namespace="{namespace}" name="{name}">{contents}</attribute></attributes>"#),
    )
    .await
    .assert_ok();
}

fn collection<'a>(response: &'a TestResponse, content_type: &str) -> Document<'a> {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], content_type);
    let document = Document::parse(response.text()).expect("well-formed search response XML");
    assert_eq!(document.root_element().tag_name().name(), "collection");
    document
}

fn children<'a, 'input: 'a>(
    node: Node<'a, 'input>,
    name: &str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

fn child<'a, 'input: 'a>(node: Node<'a, 'input>, name: &str) -> Node<'a, 'input> {
    children(node, name)
        .next()
        .unwrap_or_else(|| panic!("expected <{name}> in {node:?}"))
}

fn assert_ids(
    response: &TestResponse,
    element: &str,
    matches: usize,
    expected: &[(&str, Option<&str>)],
) {
    let document = collection(response, API_XML);
    let root = document.root_element();
    assert_eq!(
        root.attribute("matches"),
        Some(matches.to_string().as_str()),
        "{}",
        response.text()
    );
    let rows: Vec<_> = root
        .children()
        .filter(Node::is_element)
        .map(|node| {
            assert!(node.has_tag_name(element), "{}", response.text());
            let project = node.attribute("project");
            assert_eq!(node.attributes().len(), 1 + usize::from(project.is_some()));
            assert!(
                !node.has_children(),
                "ID unexpectedly included metadata: {node:?}"
            );
            (node.attribute("name").expect("ID name"), project)
        })
        .collect();
    assert_eq!(rows, expected, "{}", response.text());
}

#[tokio::test]
async fn project_package_and_repository_searches_preserve_the_wire_contract() {
    let api = SourceApi::start().await;
    identify(&api).await;
    put(
        &api,
        "/source/Search/_meta",
        r#"<project><title>Search &amp; release</title><description>Published metadata</description>
          <person userid="alice" role="maintainer"/><build><disable/></build>
          <repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    for (name, meta) in [
        (
            "probe_alpha",
            r#"<package><title>Search 100% complete</title><description>Two distinct roles</description>
               <person userid="alice" role="maintainer"/><person userid="bob" role="bugowner"/></package>"#,
        ),
        (
            "probeXalpha",
            "<package><title>Search 100x complete</title></package>",
        ),
    ] {
        put(&api, &format!("/source/Search/{name}/_meta"), meta).await;
    }

    let project = get(
        &api,
        BOB,
        "/search/project",
        &[(
            "match",
            "([starts-with(@name,'sea') and not(ends-with(@name,'base'))])",
        )],
    )
    .await;
    let document = collection(&project, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1"));
    let project = child(root, "project");
    assert_eq!(project.attribute("name"), Some("Search"));
    assert_eq!(child(project, "title").text(), Some("Search & release"));
    assert_eq!(
        child(project, "description").text(),
        Some("Published metadata")
    );
    let maintainer = children(project, "person")
        .find(|person| person.attribute("userid") == Some("alice"))
        .expect("explicit maintainer included in full project metadata");
    assert_eq!(maintainer.attribute("role"), Some("maintainer"));
    child(child(project, "build"), "disable");
    let repository = child(project, "repository");
    assert_eq!(repository.attribute("name"), Some("standard"));
    assert_eq!(child(repository, "arch").text(), Some("x86_64"));

    let package = "/search/package";
    let match_expr = "@project='Search' and @name!='probeXalpha'";
    let params = [("match", match_expr)];
    let empty_post = api
        .call(
            Method::POST,
            &format!("{package}?{}", form(&params)),
            Some(BOB),
            "",
        )
        .await;
    let form_post = post_form(&api, BOB, package, &params).await;
    let package_get = get(&api, BOB, package, &params).await;
    let document = collection(&package_get, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1"));
    let result = child(root, "package");
    assert_eq!(result.attribute("name"), Some("probe_alpha"));
    assert_eq!(result.attribute("project"), Some("Search"));
    assert_eq!(child(result, "title").text(), Some("Search 100% complete"));
    assert_eq!(
        child(result, "description").text(),
        Some("Two distinct roles")
    );
    let mut roles: Vec<_> = children(result, "person")
        .map(|person| (person.attribute("userid"), person.attribute("role")))
        .collect();
    roles.sort_unstable();
    assert_eq!(
        roles,
        [
            (Some("alice"), Some("maintainer")),
            (Some("bob"), Some("bugowner"))
        ]
    );
    for post in [empty_post, form_post] {
        post.assert_status(StatusCode::OK);
        assert_eq!(post.headers[header::CONTENT_TYPE], API_XML);
        assert_eq!(post.body, package_get.body);
    }

    for path in [PROJECT_ID, "/search/project_id"] {
        for params in [&[][..], &[("match", "*")], &[("match", "\t ")]] {
            assert_ids(
                &get(&api, BOB, path, params).await,
                "project",
                1,
                &[("Search", None)],
            );
        }
    }
    for path in [PACKAGE_ID, "/search/package_id"] {
        assert_ids(
            &get(&api, BOB, path, &[]).await,
            "package",
            2,
            &[
                ("probeXalpha", Some("Search")),
                ("probe_alpha", Some("Search")),
            ],
        );
    }
    for predicate in ["contains(@name,'PROBE_')", "contains(title,'100%')"] {
        assert_ids(
            &get(&api, BOB, PACKAGE_ID, &[("match", predicate)]).await,
            "package",
            1,
            &[("probe_alpha", Some("Search"))],
        );
    }
    assert_ids(
        &get(&api, BOB, REPOSITORY_ID, &[("match", "@project='Search'")]).await,
        "repository",
        1,
        &[("standard", Some("Search"))],
    );
    api.close().await;
}

#[tokio::test]
async fn search_rejects_missing_full_match_unknown_xpath_and_excessive_predicates() {
    let api = SourceApi::start().await;
    for method in [Method::GET, Method::POST] {
        api.call(method, PROJECT_ID, None, "")
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    }
    for path in ["/search/project", "/search/package"] {
        for params in [&[][..], &[("match", "")], &[("match", " \t\n")]] {
            get(&api, BOB, path, params).await.assert_error_summary(
                StatusCode::BAD_REQUEST,
                "empty_match",
                "No predicate found in match argument",
            );
        }
    }
    post_form(&api, BOB, "/search/package", &[("match", " ")])
        .await
        .assert_error(StatusCode::BAD_REQUEST, "empty_match");
    for predicate in [
        "(",
        "unknown(@name)",
        "child::package",
        "@unlisted='x'",
        "@project='x'",
    ] {
        get(&api, BOB, PROJECT_ID, &[("match", predicate)])
            .await
            .assert_error(StatusCode::BAD_REQUEST, "illegal_xpath_error");
    }
    put(&api, "/source/Bounds/_meta", "<project/>").await;

    // A single literal crosses the byte limit without adding syntax or nodes.
    let wide = |length| format!("@name='{}'", "é".repeat(length));
    // Parentheses alone do not deepen the AST; not() does.
    let deep = |depth| {
        format!(
            "{}@name='Bounds'{}",
            "not(".repeat(depth),
            ")".repeat(depth)
        )
    };
    // The root OR and each comparison consume one node. This stays below the byte limit.
    let many = |nodes| vec!["@name='Bounds'"; nodes].join(" or ");
    for (at_limit, over_limit, expected) in [
        (wide(4_092), wide(4_093), &[][..]),
        (deep(15), deep(16), &[][..]),
        (many(255), many(256), &[("Bounds", None)][..]),
    ] {
        assert_ids(
            &get(&api, BOB, PROJECT_ID, &[("match", &at_limit)]).await,
            "project",
            expected.len(),
            expected,
        );
        get(&api, BOB, PROJECT_ID, &[("match", &over_limit)])
            .await
            .assert_error(StatusCode::BAD_REQUEST, "illegal_xpath_error");
    }
    api.close().await;
}

#[tokio::test]
async fn xpath_roles_and_attributes_keep_each_relation_in_its_own_scope() {
    let api = SourceApi::start().await;
    identify(&api).await;
    put(
        &api,
        "/source/Scopes/_meta",
        r#"<project><person userid="alice" role="bugowner"/></project>"#,
    )
    .await;
    for (name, meta) in [
        ("binary", "<package/>"),
        ("inherited", "<package/>"),
        (
            "local",
            r#"<package><person userid="alice" role="maintainer"/><person userid="bob" role="bugowner"/></package>"#,
        ),
    ] {
        put(&api, &format!("/source/Scopes/{name}/_meta"), meta).await;
    }
    put(&api, "/source/Unmarked/_meta", "<project/>").await;
    put(&api, "/source/Unmarked/other/_meta", "<package/>").await;
    put(
        &api,
        "/attribute/Scope/_meta",
        r#"<namespace name="Scope"/>"#,
    )
    .await;
    define(&api, "Scope", "Marker", "").await;
    define(
        &api,
        "Scope",
        "DefaultOnly",
        "<default><value>enabled</value></default>",
    )
    .await;

    for path in [
        "/source/Scopes",
        "/source/Scopes/local",
        "/source/Scopes/binary/probe",
    ] {
        set_attribute(&api, path, "Scope", "Marker", "").await;
    }

    let local = &[("local", Some("Scopes"))][..];
    for (predicate, expected) in [
        ("boolean(person/@role)", local),
        ("person[@userid='bob' and @role='bugowner']", local),
        ("person[@userid='alice' and @role='bugowner']", &[]),
        ("person[@userid='alice' or @role='bugowner']", local),
        ("person/@userid='alice' and person/@role='bugowner'", &[]),
        (
            "person/@userid='alice' and person/@role='maintainer'",
            local,
        ),
        ("attribute/@name='Scope:Marker'", local),
        ("attribute/@name='Scope:DefaultOnly'", &[]),
        (
            "project/attribute/@name='Scope:Marker'",
            &[
                ("binary", Some("Scopes")),
                ("inherited", Some("Scopes")),
                ("local", Some("Scopes")),
            ],
        ),
    ] {
        assert_ids(
            &get(&api, BOB, PACKAGE_ID, &[("match", predicate)]).await,
            "package",
            expected.len(),
            expected,
        );
    }
    assert_ids(
        &get(
            &api,
            BOB,
            PROJECT_ID,
            &[("match", "attribute/@name='Scope:Marker'")],
        )
        .await,
        "project",
        1,
        &[("Scopes", None)],
    );
    api.close().await;
}

#[tokio::test]
async fn search_authorizes_projects_packages_and_related_rows_before_matching_and_paging() {
    let api = SourceApi::start().await;
    identify(&api).await;
    put(
        &api,
        "/source/ASecret/_meta",
        r#"<project><group groupid="release_team" role="reader"/><access><disable/></access>
          <repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put(&api, "/source/ASecret/probe/_meta", "<package/>").await;
    put(
        &api,
        "/source/BVisible/_meta",
        r#"<project><link project="ASecret"/><devel project="ASecret"/>
          <repository name="standard"><path project="ASecret" repository="standard"/>
          <arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put(
        &api,
        "/source/BVisible/probe/_meta",
        r#"<package><devel project="ASecret" package="probe"/></package>"#,
    )
    .await;
    put(&api, "/source/CVisible/_meta", "<project/>").await;
    put(&api, "/source/CVisible/probe/_meta", "<package/>").await;

    for (token, matches, first, second) in [
        (BOB, 2, "BVisible", "CVisible"),
        (ALICE, 3, "ASecret", "BVisible"),
        (ADMIN, 3, "ASecret", "BVisible"),
    ] {
        for (offset, result) in [("0", first), ("1", second)] {
            let params = [
                ("match", "@name='probe'"),
                ("limit", "1"),
                ("offset", offset),
            ];
            assert_ids(
                &get(&api, token, PACKAGE_ID, &params).await,
                "package",
                matches,
                &[("probe", Some(result))],
            );
            assert_ids(
                &get(
                    &api,
                    token,
                    PROJECT_ID,
                    &[("limit", "1"), ("offset", offset)],
                )
                .await,
                "project",
                matches,
                &[(result, None)],
            );
        }
        for params in [
            [("limit", "0"), ("offset", "0")],
            [("limit", "1"), ("offset", "20")],
        ] {
            assert_ids(
                &get(&api, token, PACKAGE_ID, &params).await,
                "package",
                matches,
                &[],
            );
        }
    }

    for (path, element, name, predicate) in [
        (PACKAGE_ID, "package", "probe", "devel/@project='ASecret'"),
        (
            REPOSITORY_ID,
            "repository",
            "standard",
            "path/@project='ASecret'",
        ),
    ] {
        let visible = &[(name, Some("BVisible"))][..];
        for (token, positive, negative) in [(BOB, &[][..], visible), (ALICE, visible, &[][..])] {
            for (predicate, expected) in [
                (predicate.to_owned(), positive),
                (format!("not({predicate})"), negative),
            ] {
                let predicate = format!("@project='BVisible' and {predicate}");
                assert_ids(
                    &get(&api, token, path, &[("match", &predicate)]).await,
                    element,
                    expected.len(),
                    expected,
                );
            }
        }
    }

    for (token, exposes_related) in [(BOB, false), (ALICE, true)] {
        let response = get(
            &api,
            token,
            "/search/project",
            &[("match", "@name='BVisible'")],
        )
        .await;
        let document = collection(&response, API_XML);
        let project = child(document.root_element(), "project");
        for name in ["link", "devel"] {
            assert_eq!(
                children(project, name)
                    .next()
                    .and_then(|node| node.attribute("project")),
                exposes_related.then_some("ASecret")
            );
        }
        let repository = child(project, "repository");
        assert_eq!(
            children(repository, "path")
                .next()
                .and_then(|node| node.attribute("project")),
            exposes_related.then_some("ASecret")
        );

        let response = get(
            &api,
            token,
            "/search/package",
            &[("match", "@project='BVisible' and @name='probe'")],
        )
        .await;
        let document = collection(&response, API_XML);
        let package = child(document.root_element(), "package");
        assert_eq!(
            children(package, "devel")
                .next()
                .and_then(|node| node.attribute("project")),
            exposes_related.then_some("ASecret")
        );
        assert_eq!(response.text().contains("ASecret"), exposes_related);
    }
    api.close().await;
}

#[tokio::test]
async fn an_explicit_full_page_can_be_smaller_than_the_full_search_cap() {
    let api = SourceApi::start().await;
    put(&api, "/source/Many/_meta", "<project/>").await;
    sqlx::query(
        "INSERT INTO packages(project_id, name, title)
         SELECT p.id, 'probe-' || lpad(n::text, 5, '0'), 'Full metadata'
         FROM projects p CROSS JOIN generate_series(1, 10001) n WHERE p.name = 'Many'",
    )
    .execute(api.db().pool())
    .await
    .expect("seed a project just over the full-result cap");

    let path = "/search/package";
    let filter = ("match", "@project='Many'");
    get(&api, BOB, path, &[filter]).await.assert_error(
        StatusCode::FORBIDDEN,
        "search_results_exceed_configured_limit",
    );
    // Offset alone does not rewrite the cap. At exactly 10,000 matches the same
    // implicit limit is accepted; use an offset to avoid rendering all 10,000.
    get(&api, BOB, path, &[filter, ("offset", "10000")])
        .await
        .assert_error(
            StatusCode::FORBIDDEN,
            "search_results_exceed_configured_limit",
        );
    let at_cap = get(
        &api,
        BOB,
        path,
        &[
            ("match", "@project='Many' and @name!='probe-10001'"),
            ("offset", "10000"),
        ],
    )
    .await;
    let document = collection(&at_cap, API_XML);
    assert_eq!(document.root_element().attribute("matches"), Some("10000"));
    assert_eq!(children(document.root_element(), "package").count(), 0);

    let response = get(
        &api,
        BOB,
        path,
        &[filter, ("limit", "1"), ("offset", "10000")],
    )
    .await;
    let document = collection(&response, API_XML);
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("10001"));
    assert_eq!(children(root, "package").count(), 1);
    let package = child(root, "package");
    assert_eq!(package.attribute("name"), Some("probe-10001"));
    assert_eq!(package.attribute("project"), Some("Many"));
    assert_eq!(child(package, "title").text(), Some("Full metadata"));
    api.close().await;
}
