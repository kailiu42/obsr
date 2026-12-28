#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_db::source::{
    packages::{PackageRepository as _, PgPackages},
    projects::{PgProjects, ProjectRepository as _},
};
use roxmltree::Document;
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use url::form_urlencoded;

const SEARCH: &str = "/ui-api/v1/search";
type Id<'a> = (&'a str, Option<&'a str>);

fn uri(path: &str, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().copied())
        .finish();
    format!("{path}?{query}")
}

async fn browser_get(api: &SourceApi, uri: &str, cookie: Option<&str>) -> TestResponse {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    api.send(request.body(Body::empty()).expect("browser request"))
        .await
}

async fn put_meta(api: &SourceApi, source: &str, metadata: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{source}/_meta"),
        Some(ADMIN),
        metadata.to_owned(),
    )
    .await
    .assert_ok();
}

fn json_body(response: &TestResponse) -> Value {
    serde_json::from_slice(&response.body).expect("JSON response")
}

fn assert_page(response: &TestResponse, total: usize, expected: &[Id<'_>]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
    let items: Vec<_> = expected
        .iter()
        .map(|&(name, project)| json!({"name": name, "project": project}))
        .collect();
    assert_eq!(json_body(response), json!({"items": items, "total": total}));
}

async fn assert_xml_page(
    api: &SourceApi,
    bearer: Option<&str>,
    kind: &str,
    params: &[(&str, &str)],
    total: usize,
    expected: &[Id<'_>],
) {
    let path = uri(&format!("/search/{kind}/id"), params);
    let response = api.call(Method::GET, &path, bearer, "").await;
    if bearer.is_none() {
        // The XML endpoint requires a bearer even when UI anonymous reads are enabled.
        response.assert_status(StatusCode::UNAUTHORIZED);
        return;
    }
    response.assert_status(StatusCode::OK);
    let xml = Document::parse(response.text()).expect("XML search result");
    let root = xml.root_element();
    assert!(root.has_tag_name("collection"));
    assert_eq!(root.attribute("matches"), Some(total.to_string().as_str()));
    let items: Vec<_> = root
        .children()
        .filter(roxmltree::Node::is_element)
        .map(|item| {
            assert!(item.has_tag_name(kind));
            (
                item.attribute("name").expect("ID"),
                item.attribute("project"),
            )
        })
        .collect();
    assert_eq!(items, expected);
}

#[tokio::test]
async fn filters_visibility_before_counting_and_paging_like_xml_id_search() {
    let api = SourceApi::start().await;
    let alice = api.session(ALICE).await;
    let bob = api.session(BOB).await;
    let admin = api.session(ADMIN).await;
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><anonymous>on</anonymous><unlisted_projects_filter>^CFindUnlisted$</unlisted_projects_filter></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);

    for (project, metadata) in [
        ("CFindUnlisted", "<project/>"),
        (
            "AFindSecret",
            r#"<project><group groupid="release_team" role="reader"/><access><disable/></access></project>"#,
        ),
        ("AAFindDeleted", "<project/>"),
        ("BFindPublic", "<project/>"),
    ] {
        put_meta(&api, project, metadata).await;
        put_meta(&api, &format!("{project}/find-shared"), "<package/>").await;
    }
    // Source access does not hide package IDs, unlike the parent project's access flag.
    put_meta(
        &api,
        "BFindPublic/find-zeta",
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await;
    put_meta(&api, "CFindUnlisted/find-alpha", "<package/>").await;
    put_meta(&api, "BFindPublic/find-archived", "<package/>").await;
    for target in ["/source/BFindPublic/find-archived", "/source/AAFindDeleted"] {
        api.call(Method::DELETE, target, Some(ADMIN), "")
            .await
            .assert_ok();
    }

    for (path, names) in [
        ("/ui-api/v1/projects?q=find", &["BFindPublic"][..]),
        (
            "/ui-api/v1/projects?q=find&all=true",
            &["BFindPublic", "CFindUnlisted"][..],
        ),
    ] {
        let response = browser_get(&api, path, Some(&bob)).await;
        response.assert_status(StatusCode::OK);
        let result = json_body(&response);
        let listed: Vec<_> = result["items"]
            .as_array()
            .expect("project directory items")
            .iter()
            .map(|item| item["name"].as_str().expect("project name"))
            .collect();
        assert_eq!(listed, names);
    }

    let projects = [
        ("AFindSecret", None),
        ("BFindPublic", None),
        ("CFindUnlisted", None),
    ];
    let packages = [
        ("find-shared", Some("AFindSecret")),
        ("find-shared", Some("BFindPublic")),
        ("find-zeta", Some("BFindPublic")),
        ("find-alpha", Some("CFindUnlisted")),
        ("find-shared", Some("CFindUnlisted")),
    ];
    for (bearer, cookie, sees_private) in [
        (None, None, false),
        (Some(BOB), Some(bob.as_str()), false),
        (Some(ALICE), Some(alice.as_str()), true),
        (Some(ADMIN), Some(admin.as_str()), true),
    ] {
        let first_visible = usize::from(!sees_private);
        for (kind, rows) in [
            ("project", &projects[first_visible..]),
            ("package", &packages[first_visible..]),
        ] {
            let path = uri(SEARCH, &[("kind", kind), ("q", " \tFiNd\u{2003}")]);
            assert_page(&browser_get(&api, &path, cookie).await, rows.len(), rows);
            assert_xml_page(
                &api,
                bearer,
                kind,
                &[("match", "contains(@name,'FiNd')")],
                rows.len(),
                rows,
            )
            .await;

            // Walk every one-row page, including the first empty one.
            for index in 0..=rows.len() {
                let expected = rows.get(index..=index).unwrap_or_default();
                let offset = index.to_string();
                let path = uri(
                    SEARCH,
                    &[
                        ("kind", kind),
                        ("q", "find"),
                        ("limit", "1"),
                        ("offset", &offset),
                    ],
                );
                assert_page(
                    &browser_get(&api, &path, cookie).await,
                    rows.len(),
                    expected,
                );
                assert_xml_page(
                    &api,
                    bearer,
                    kind,
                    &[
                        ("match", "contains(@name,'find')"),
                        ("limit", "1"),
                        ("offset", &offset),
                    ],
                    rows.len(),
                    expected,
                )
                .await;
            }
        }
    }
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><anonymous>off</anonymous></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);
    let path = uri(SEARCH, &[("kind", "project"), ("q", "find")]);
    browser_get(&api, &path, None)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    assert_page(
        &browser_get(&api, &path, Some(&bob)).await,
        2,
        &projects[1..],
    );
    api.close().await;
}

#[tokio::test]
async fn searches_names_literally_not_titles_wildcards_or_xpath() {
    let api = SourceApi::start().await;
    let bob = api.session(BOB).await;
    put_meta(
        &api,
        "Literal_probe",
        "<project><title>TitleOnly 100%</title></project>",
    )
    .await;
    put_meta(&api, "LiteralXprobe", "<project/>").await;
    put_meta(
        &api,
        "Literal_probe/literal_probe",
        "<package><title>TitleOnly 100%</title></package>",
    )
    .await;
    put_meta(&api, "Literal_probe/literalXprobe", "<package/>").await;

    for (kind, id) in [
        ("project", ("Literal_probe", None)),
        ("package", ("literal_probe", Some("Literal_probe"))),
    ] {
        for (q, expected) in [
            ("rAL_Pr", &[id][..]),
            ("literal%probe", &[][..]),
            ("100%", &[][..]),
            ("TitleOnly", &[][..]),
            ("'", &[][..]),
            ("\"", &[][..]),
            ("contains(@name,'literal')", &[][..]),
            ("' or not(@name=\"missing\") or '", &[][..]),
        ] {
            let path = uri(SEARCH, &[("kind", kind), ("q", q)]);
            assert_page(
                &browser_get(&api, &path, Some(&bob)).await,
                expected.len(),
                expected,
            );
            // XML's quoted-literal grammar cannot represent a value containing both quotes.
            if !q.contains('\'') || !q.contains('"') {
                let delimiter = if q.contains('\'') { '"' } else { '\'' };
                let predicate = format!("contains(@name,{delimiter}{q}{delimiter})");
                assert_xml_page(
                    &api,
                    Some(BOB),
                    kind,
                    &[("match", &predicate)],
                    expected.len(),
                    expected,
                )
                .await;
            }
        }
    }
    api.close().await;
}

#[tokio::test]
async fn validates_query_boundaries_and_preserves_total_on_short_and_empty_pages() {
    let api = SourceApi::start().await;
    put_meta(&api, "Paging", "<project/>").await;
    let names: Vec<_> = (0..=100).map(|index| format!("page-{index:03}")).collect();
    {
        let mut tx = api
            .db()
            .pool()
            .begin()
            .await
            .expect("begin package fixture");
        let project = PgProjects
            .get_by_name(&mut tx, &"Paging".parse().expect("project name"))
            .await
            .expect("read Paging")
            .expect("live project");
        for name in names.iter().rev() {
            PgPackages
                .create(&mut tx, project.id, &name.parse().expect("package name"))
                .await
                .expect("create package");
        }
        tx.commit().await.expect("commit package fixture");
    }
    let ids: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), Some("Paging")))
        .collect();

    let reply = browser_get(&api, "/ui-api/v1/search?kind=package&q=g", None).await;
    assert_page(&reply, ids.len(), &ids[..50]);
    for (page, expected) in [
        ("limit=1&offset=0", &ids[..1]),
        ("limit=100", &ids[..100]),
        ("limit=10&offset=95", &ids[95..]),
        ("limit=1&offset=100", &ids[100..]),
        ("offset=101", &[][..]),
        ("offset=9007199254740991", &[][..]),
    ] {
        let path = format!("{SEARCH}?kind=package&q=page&{page}");
        assert_page(&browser_get(&api, &path, None).await, ids.len(), expected);
    }
    let max_query = "é".repeat(128);
    let path = uri(
        SEARCH,
        &[
            ("kind", "package"),
            ("q", &format!(" \t{max_query}\u{2003}")),
        ],
    );
    assert_page(&browser_get(&api, &path, None).await, 0, &[]);

    let oversized = format!("{max_query}x");
    let malformed: &[&[(&str, &str)]] = &[
        &[],
        &[("kind", "project")],
        &[("q", "page")],
        &[("kind", ""), ("q", "page")],
        &[("kind", "repository"), ("q", "page")],
        &[("kind", "PROJECT"), ("q", "page")],
        &[("kind", "package"), ("q", "")],
        &[("kind", "package"), ("q", " \t\n\u{2003}")],
        &[("kind", "package"), ("q", "pa\0ge")],
        &[("kind", "package"), ("q", &oversized)],
        &[("kind", "package"), ("q", "page"), ("all", "true")],
        &[("kind", "package"), ("q", "page"), ("match", "*")],
        &[("kind", "package"), ("kind", "project"), ("q", "page")],
        &[("kind", "package"), ("q", "page"), ("q", "g")],
        &[
            ("kind", "package"),
            ("q", "page"),
            ("limit", "1"),
            ("limit", "2"),
        ],
        &[
            ("kind", "package"),
            ("q", "page"),
            ("offset", "0"),
            ("offset", "1"),
        ],
    ];
    for path in malformed.iter().map(|params| uri(SEARCH, params)).chain(
        [
            ("limit", ""),
            ("limit", "-1"),
            ("limit", "0"),
            ("limit", "101"),
            ("limit", "1.5"),
            ("limit", "4294967296"),
            ("offset", ""),
            ("offset", "-1"),
            ("offset", "1.5"),
            ("offset", "9007199254740992"),
            ("offset", "18446744073709551616"),
        ]
        .map(|param| uri(SEARCH, &[("kind", "package"), ("q", "page"), param])),
    ) {
        let response = browser_get(&api, &path, None).await;
        response.assert_status(StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}",
        );
        assert_eq!(json_body(&response)["status"], 400, "{path}");
    }
    api.close().await;
}
