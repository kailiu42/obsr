use axum::http::StatusCode;
use roxmltree::Node;

use super::{
    ADMIN, API_XML, BOB, SourceApi, TestResponse, child, children, collection, define, get,
    identify, post_form,
    published::{binary, package_id, repository_id, serve, stage},
    put, set_attribute,
};

const OWNER: &str = "/search/owner";
const MISSING: &str = "/search/missing_owner";
const ROOT_MARKER: (&str, &str) = ("attribute", "SearchOwner:Root");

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
        let response = get(&api, token, MISSING, params).await;
        let document = collection(&response, API_XML);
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
    api.close().await;
}
