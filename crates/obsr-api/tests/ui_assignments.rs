#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const FLAGS_SCHEMA: &str = "x-obsr-flags-schema";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = api
            .send(
                Request::get("/ui-api/v1/session")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("session request"),
            )
            .await;
        let csrf = json_body(&session)["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    async fn get(&self, api: &SourceApi, path: &str) -> TestResponse {
        let response = self.request_get(api, path).await;
        response.assert_status(StatusCode::OK);
        response
    }

    async fn request_get(&self, api: &SourceApi, path: &str) -> TestResponse {
        api.send(
            Request::get(path)
                .header(header::COOKIE, &self.cookie)
                .body(Body::empty())
                .expect("browser GET"),
        )
        .await
    }

    async fn assert_principal_items(
        &self,
        api: &SourceApi,
        path: &str,
        items: impl serde::Serialize,
    ) {
        let response = self.get(api, path).await;
        assert_eq!(
            response.headers[header::CACHE_CONTROL],
            "no-store",
            "{path}"
        );
        assert_eq!(json_body(&response), json!({"items": items}), "{path}");
    }

    fn put(&self, path: &str, tag: &str, body: &Value) -> Request<Body> {
        Request::put(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::IF_MATCH, tag)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("conditional PUT")
    }

    fn put_flags_v2(&self, path: &str, tag: &str, body: &Value) -> Request<Body> {
        let mut request = self.put(path, tag, body);
        request
            .headers_mut()
            .insert(FLAGS_SCHEMA, header::HeaderValue::from_static("2"));
        request
    }
}

fn json_body(response: &TestResponse) -> Value {
    serde_json::from_slice(&response.body).expect("JSON response")
}
fn tag(response: &TestResponse) -> &str {
    response.headers[header::ETAG].to_str().expect("ETag")
}
fn problem(response: &TestResponse, status: StatusCode) {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert_eq!(json_body(response)["status"], status.as_u16());
}

const PROJECT_PRINCIPALS: &str = "/ui-api/v1/projects/Core/roles/principals";
const PACKAGE_PRINCIPALS: &str = "/ui-api/v1/projects/Core/packages/pkg/roles/principals";

#[tokio::test]
async fn role_principals_require_write_access_to_the_exact_scope() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let alice = Browser::login(&api, ALICE).await;
    let bob = Browser::login(&api, BOB).await;
    for (path, document) in [
        (
            "/source/Core/_meta",
            r#"<project><person userid="bob" role="reader"/></project>"#,
        ),
        (
            "/source/Core/pkg/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        ("/source/Core/sibling/_meta", "<package/>"),
        (
            "/source/Core/locked/_meta",
            r#"<package><person userid="alice" role="maintainer"/><lock><enable/></lock></package>"#,
        ),
        (
            "/source/Locked/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        ),
        ("/source/Locked/pkg/_meta", "<package/>"),
        (
            "/source/Locked/_meta",
            r#"<project><person userid="alice" role="maintainer"/><lock><enable/></lock></project>"#,
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), document)
            .await
            .assert_ok();
    }

    let query = "?kind=user&q=al";
    for base in [PROJECT_PRINCIPALS, PACKAGE_PRINCIPALS] {
        let path = format!("{base}{query}");
        problem(
            &api.call(Method::GET, &path, None, "").await,
            StatusCode::UNAUTHORIZED,
        );
        problem(&bob.request_get(&api, &path).await, StatusCode::FORBIDDEN);
        admin.assert_principal_items(&api, &path, ["alice"]).await;
    }
    alice
        .assert_principal_items(&api, &format!("{PACKAGE_PRINCIPALS}{query}"), ["alice"])
        .await;
    for base in [
        PROJECT_PRINCIPALS,
        "/ui-api/v1/projects/Core/packages/sibling/roles/principals",
        "/ui-api/v1/projects/Core/packages/locked/roles/principals",
        "/ui-api/v1/projects/Locked/roles/principals",
        "/ui-api/v1/projects/Locked/packages/pkg/roles/principals",
    ] {
        let path = format!("{base}{query}");
        problem(&alice.request_get(&api, &path).await, StatusCode::FORBIDDEN);
    }
    problem(
        &alice
            .request_get(
                &api,
                &format!("/ui-api/v1/projects/Core/packages/missing/roles/principals{query}"),
            )
            .await,
        StatusCode::NOT_FOUND,
    );

    let hidden_project = format!("/ui-api/v1/projects/Hidden/roles/principals{query}");
    let hidden_package = format!("/ui-api/v1/projects/Hidden/packages/pkg/roles/principals{query}");
    let missing_project = bob.request_get(&api, &hidden_project).await;
    let missing_package = bob.request_get(&api, &hidden_package).await;
    api.call(
        Method::PUT,
        "/source/Hidden/_meta",
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Hidden/pkg/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    for (path, missing) in [
        (&hidden_project, missing_project),
        (&hidden_package, missing_package),
    ] {
        problem(&missing, StatusCode::NOT_FOUND);
        let hidden = bob.request_get(&api, path).await;
        problem(&hidden, StatusCode::NOT_FOUND);
        assert_eq!(json_body(&hidden), json_body(&missing), "{path}");
        admin.assert_principal_items(&api, path, ["alice"]).await;
    }
    api.close().await;
}

#[tokio::test]
async fn role_principals_return_bounded_literal_name_matches() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    api.call(Method::PUT, "/source/Core/_meta", Some(ADMIN), "<project/>")
        .await
        .assert_ok();
    api.call(
        Method::PUT,
        "/source/Core/pkg/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();

    let user_names: Vec<_> = (0..25).map(|n| format!("candidate-user{n:02}")).collect();
    let group_names: Vec<_> = (0..25).map(|n| format!("candidate-group{n:02}")).collect();
    let pool = api.db().pool();
    sqlx::query(
        "INSERT INTO users (login, realname, email, suspended_at)
         SELECT name, 'Private Name', 'private@example.test', NULL FROM unnest($1::text[]) AS name
         UNION ALL VALUES
             ('MIXED-Zulu', NULL, NULL, NULL),
             ('mIxEd-alpha', NULL, NULL, NULL),
             ('MiXeD-Alpha', NULL, NULL, NULL),
             ('mixed-Absent', NULL, NULL, now()),
             ('other-mixed-user', 'mixed-name', 'mixed@example.test', NULL),
             ('literal_user', NULL, NULL, NULL),
             ('literal-user', NULL, NULL, NULL)",
    )
    .bind(&user_names)
    .execute(pool)
    .await
    .expect("seed role candidate users");
    sqlx::query(
        "INSERT INTO groups (title, email)
         SELECT name, 'private@example.test' FROM unnest($1::text[]) AS name
         UNION ALL VALUES
             ('MIXED-Zulu', NULL),
             ('mIxEd-Alpha', NULL),
             ('other-mixed-group', 'mixed@example.test'),
             ('literal_group', NULL),
             ('literal-group', NULL)",
    )
    .bind(&group_names)
    .execute(pool)
    .await
    .expect("seed role candidate groups");

    for base in [PROJECT_PRINCIPALS, PACKAGE_PRINCIPALS] {
        for query in [
            "",
            "?q=candidate",
            "?kind=user",
            "?kind=&q=candidate",
            "?kind=person&q=candidate",
            "?kind=User&q=candidate",
            "?kind=user&q=",
            "?kind=group&q=%20%09%20",
            "?kind=user&q=%00",
            "?kind=user&q=candidate&limit=",
            "?kind=user&q=candidate&limit=ten",
            "?kind=user&q=candidate&limit=1.5",
            "?kind=user&q=candidate&limit=-1",
            "?kind=user&q=candidate&limit=0",
            "?kind=user&q=candidate&limit=21",
        ] {
            let response = admin.request_get(&api, &format!("{base}{query}")).await;
            problem(&response, StatusCode::BAD_REQUEST);
            assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        }
        for (kind, names, mixed, literal) in [
            (
                "user",
                &user_names,
                &["MiXeD-Alpha", "mIxEd-alpha", "MIXED-Zulu"][..],
                "literal_user",
            ),
            (
                "group",
                &group_names,
                &["mIxEd-Alpha", "MIXED-Zulu"][..],
                "literal_group",
            ),
        ] {
            for (limit, count) in [("&limit=1", 1), ("", 10), ("&limit=20", 20)] {
                admin
                    .assert_principal_items(
                        &api,
                        &format!("{base}?kind={kind}&q=candidate{limit}"),
                        &names[..count],
                    )
                    .await;
            }
            for (query, items) in [
                ("%20%09mIxEd%20", mixed),
                ("LiTeRaL_", &[literal][..]),
                ("literal%25", &[][..]),
                ("nonexistent", &[][..]),
            ] {
                admin
                    .assert_principal_items(&api, &format!("{base}?kind={kind}&q={query}"), items)
                    .await;
            }
        }
    }
    api.close().await;
}

#[tokio::test]
async fn canonical_sections_are_identical_on_put_and_get_for_the_same_etag() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    api.session(ALICE).await;
    api.session(BOB).await;
    let bindings = json!({
        "users":[{"login":"bob","role":"reader"},{"login":"alice","role":"reader"},{"login":"admin","role":"maintainer"}],
        "groups":[{"title":"release_team","role":"reader"},{"title":"release_team","role":"bugowner"}]
    });
    let build = json!({"kind":"build","state":"disable","repository":"standard","arch":null});
    let fallback = json!({"kind":"build","state":"enable","repository":null,"arch":null});
    let publish = json!({"kind":"publish","state":"disable","repository":null,"arch":null});
    for (base, xml_path, document) in [
        (
            "/ui-api/v1/projects/Core",
            "/source/Core/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/ui-api/v1/projects/Core/packages/pkg",
            "/source/Core/pkg/_meta",
            "<package/>",
        ),
    ] {
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        let roles = format!("{base}/roles");
        let flags = format!("{base}/flags");
        let initial = admin.get(&api, &roles).await;
        let saved = api.send(admin.put(&roles, tag(&initial), &bindings)).await;
        saved.assert_status(StatusCode::OK);
        let read = admin.get(&api, &roles).await;
        assert_eq!(tag(&saved), tag(&read));
        assert_eq!(saved.body, read.body);
        assert_eq!(
            json_body(&read),
            json!({
                "users":[bindings["users"][2], bindings["users"][1], bindings["users"][0]],
                "groups":[bindings["groups"][1], bindings["groups"][0]]
            })
        );
        let mixed = json!({"flags":[build,publish,fallback]});
        let grouped = json!({"flags":[publish,build,fallback]});
        let first = api.send(admin.put(&flags, tag(&read), &mixed)).await;
        first.assert_status(StatusCode::OK);
        assert_eq!(json_body(&first), json!({"flags":[build,fallback,publish]}));
        let second = api.send(admin.put(&flags, tag(&first), &grouped)).await;
        second.assert_status(StatusCode::OK);
        for response in [second, admin.get(&api, &flags).await] {
            assert_eq!(tag(&first), tag(&response));
            assert_eq!(first.body, response.body);
        }
    }
    api.close().await;
}

#[tokio::test]
async fn structured_edits_preserve_other_sections_and_share_the_full_meta_tag() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    let _alice = Browser::login(&api, ALICE).await;
    for (base, xml_path, document) in [
        (
            "/ui-api/v1/projects/Core",
            "/source/Core/_meta",
            r#"<project><title>Keep</title><person userid="alice" role="reviewer"/><binarydownload><disable/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/ui-api/v1/projects/Core/packages/pkg",
            "/source/Core/pkg/_meta",
            r#"<package><title>Keep</title><person userid="alice" role="reviewer"/><binarydownload><disable/></binarydownload></package>"#,
        ),
    ] {
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        let roles = format!("{base}/roles");
        let flags = format!("{base}/flags");
        let meta = format!("{base}/meta");
        let original = admin.get(&api, &roles).await;
        let initial = tag(&original);
        assert_eq!(initial, tag(&admin.get(&api, &meta).await));
        assert!(!original.text().contains("reviewer"));
        let bindings = json!({"users":[{"login":"alice","role":"maintainer"}],"groups":[{"title":"release_team","role":"reader"}]});
        let rules = json!({"flags":[{"kind":"build","state":"disable","repository":null,"arch":null},{"kind":"build","state":"enable","repository":"standard","arch":"x86_64"}]});
        let mut missing = admin.put(&roles, initial, &bindings);
        missing.headers_mut().remove(header::IF_MATCH);
        problem(&api.send(missing).await, StatusCode::PRECONDITION_REQUIRED);
        let mut csrf = admin.put(&flags, initial, &rules);
        csrf.headers_mut().remove("x-csrf-token");
        problem(&api.send(csrf).await, StatusCode::FORBIDDEN);
        problem(
            &api.send(bob.put(&roles, initial, &bindings)).await,
            StatusCode::FORBIDDEN,
        );
        for (path, invalid) in [
            (
                &roles,
                json!({"users":[{"login":"alice","role":"reviewer"}],"groups":[]}),
            ),
            (
                &flags,
                json!({"flags":[{"kind":"access","state":"enable"}]}),
            ),
        ] {
            problem(
                &api.send(admin.put(path, initial, &invalid)).await,
                StatusCode::BAD_REQUEST,
            );
        }
        let (a, b) = tokio::join!(
            api.send(admin.put(&roles, initial, &bindings)),
            api.send(admin.put(&flags, initial, &rules))
        );
        let (winner, loser, path, body) = if a.status == StatusCode::OK {
            (a, b, &flags, &rules)
        } else {
            (b, a, &roles, &bindings)
        };
        winner.assert_status(StatusCode::OK);
        problem(&loser, StatusCode::PRECONDITION_FAILED);
        let saved = api.send(admin.put(path, tag(&winner), body)).await;
        saved.assert_status(StatusCode::OK);
        assert_eq!(json_body(&admin.get(&api, &roles).await), bindings);
        assert_eq!(json_body(&admin.get(&api, &flags).await), rules);
        let updated = admin.get(&api, &meta).await;
        assert_eq!(tag(&saved), tag(&updated));
        let xml = json_body(&updated);
        let content = xml["content"].as_str().expect("XML metadata");
        let root = roxmltree::Document::parse(content).expect("canonical metadata");
        let mut children = root.root_element().children();
        assert!(
            children
                .clone()
                .any(|n| n.has_tag_name("title") && n.text() == Some("Keep"))
        );
        assert!(children.clone().any(|n| n.has_tag_name("person")
            && n.attribute("role") == Some("reviewer")
            && n.attribute("userid") == Some("alice")));
        assert!(children.any(|n| n.has_tag_name("binarydownload")
            && n.children().any(|rule| rule.has_tag_name("disable"))));
        let cleared = api
            .send(admin.put(&flags, tag(&updated), &json!({"flags":[]})))
            .await;
        cleared.assert_status(StatusCode::OK);
        assert!(
            !api.call(Method::GET, xml_path, Some(ADMIN), "")
                .await
                .text()
                .contains("<build>")
        );
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        problem(
            &api.send(admin.put(&flags, tag(&cleared), &rules)).await,
            StatusCode::PRECONDITION_FAILED,
        );
    }
    api.close().await;
}

const CORE_BASELINE: &str = "/ui-api/v1/projects/Core/flag-baseline";
const PROJECT_FLAGS: &str = "/ui-api/v1/projects/Core/flags";
const PACKAGE_FLAGS: &str = "/ui-api/v1/projects/Core/packages/pkg/flags";

async fn put_source_fixture(api: &SourceApi, path: &str, content: impl Into<Body>) {
    api.call(Method::PUT, path, Some(ADMIN), content)
        .await
        .assert_status(StatusCode::OK);
}

async fn read_baseline(api: &SourceApi, browser: &Browser, path: &str) -> Value {
    let body = json_body(&browser.get(api, path).await);
    assert!(
        body["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty()),
        "{path}: missing baseline version"
    );
    body
}

fn baseline_flag(state: Option<&str>, source: &str) -> Value {
    json!({"state": state, "source": source, "repository": null, "arch": null})
}

fn project_flag(state: &str, repository: Option<&str>, arch: Option<&str>) -> Value {
    json!({"state": state, "source": "project", "repository": repository, "arch": arch})
}

#[tokio::test]
async fn check_flags_round_trip_and_guard_legacy_replacements_at_both_scopes() {
    let api = SourceApi::configured(None, |api, _| api.with_check_writes(true)).await;
    let admin = Browser::login(&api, ADMIN).await;
    let original = json!({"flags": [
        {"kind": "check", "state": "disable", "repository": "standard", "arch": null},
        {"kind": "check", "state": "enable", "repository": null, "arch": "aarch64"},
    ]});
    let replacement = json!({"flags": [
        {"kind": "check", "state": "disable", "repository": null, "arch": null},
        {"kind": "check", "state": "enable", "repository": "standard", "arch": "x86_64"},
    ]});
    let empty = json!({"flags": []});
    for (path, xml_path, document) in [
        (
            PROJECT_FLAGS,
            "/source/Core/_meta",
            r#"<project><check><disable repository="standard"/><enable arch="aarch64"/></check>
                <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
            </project>"#,
        ),
        (
            PACKAGE_FLAGS,
            "/source/Core/pkg/_meta",
            r#"<package><check><disable repository="standard"/><enable arch="aarch64"/></check></package>"#,
        ),
    ] {
        put_source_fixture(&api, xml_path, document).await;
        let initial = admin.get(&api, path).await;
        assert_eq!(json_body(&initial), original);

        let mut missing = admin.put(path, tag(&initial), &empty);
        missing.headers_mut().remove(header::IF_MATCH);
        problem(&api.send(missing).await, StatusCode::PRECONDITION_REQUIRED);

        for version in [None, Some("1"), Some("02")] {
            let mut legacy = admin.put(path, tag(&initial), &empty);
            if let Some(version) = version {
                legacy
                    .headers_mut()
                    .insert(FLAGS_SCHEMA, header::HeaderValue::from_static(version));
            }
            let response = api.send(legacy).await;
            problem(&response, StatusCode::CONFLICT);
            assert_eq!(json_body(&response)["code"], "flag_schema_outdated");
        }
        let unchanged = api.send(admin.put(path, tag(&initial), &original)).await;
        unchanged.assert_status(StatusCode::OK);
        assert_eq!(tag(&unchanged), tag(&initial));

        let changed = api
            .send(admin.put_flags_v2(path, tag(&initial), &replacement))
            .await;
        changed.assert_status(StatusCode::OK);
        assert_ne!(tag(&changed), tag(&initial));
        let read = admin.get(&api, path).await;
        assert_eq!(tag(&read), tag(&changed));
        assert_eq!(json_body(&read), replacement);
        assert_eq!(read.body, changed.body);

        let xml = api.call(Method::GET, xml_path, Some(ADMIN), "").await;
        xml.assert_status(StatusCode::OK);
        let document = roxmltree::Document::parse(xml.text()).expect("metadata XML");
        let check = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name("check"))
            .expect("check rules");
        let rules: Vec<_> = check
            .children()
            .filter(roxmltree::Node::is_element)
            .map(|node| {
                (
                    node.tag_name().name(),
                    node.attribute("repository"),
                    node.attribute("arch"),
                )
            })
            .collect();
        assert_eq!(
            rules,
            [
                ("disable", None, None),
                ("enable", Some("standard"), Some("x86_64"))
            ]
        );

        let weak = format!("W/{}", tag(&changed));
        for revision in [tag(&initial), weak.as_str()] {
            let stale = api.send(admin.put(path, revision, &empty)).await;
            problem(&stale, StatusCode::PRECONDITION_FAILED);
            assert_eq!(tag(&stale), tag(&changed));
        }

        let cleared = api
            .send(admin.put_flags_v2(path, tag(&changed), &empty))
            .await;
        cleared.assert_status(StatusCode::OK);
        assert_eq!(json_body(&cleared), empty);
        let read = admin.get(&api, path).await;
        assert_eq!(tag(&read), tag(&cleared));
        assert_eq!(json_body(&read), empty);
        assert!(
            !api.call(Method::GET, xml_path, Some(ADMIN), "")
                .await
                .text()
                .contains("<check>")
        );
    }
    api.close().await;
}

#[tokio::test]
async fn schema_v2_does_not_enable_check_writes() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    put_source_fixture(&api, "/source/Core/_meta", "<project/>").await;
    put_source_fixture(&api, "/source/Core/pkg/_meta", "<package/>").await;
    let rules = json!({"flags":[{"kind":"check","state":"disable"}]});
    for path in [PROJECT_FLAGS, PACKAGE_FLAGS] {
        let initial = admin.get(&api, path).await;
        let rejected = api
            .send(admin.put_flags_v2(path, tag(&initial), &rules))
            .await;
        problem(&rejected, StatusCode::CONFLICT);
        assert_eq!(json_body(&rejected)["code"], "check_writes_disabled");
        let read = admin.get(&api, path).await;
        assert_eq!(tag(&read), tag(&initial));
        assert_eq!(json_body(&read), json!({"flags":[]}));
    }
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_preserves_target_order_and_resolves_project_and_inherited_flags() {
    let api = SourceApi::configured(None, |api, _| api.with_check_writes(true)).await;
    let admin = Browser::login(&api, ADMIN).await;
    for (path, content) in [
        (
            "/source/Origin/_meta",
            r#"<project><repository name="standard">
                <arch>x86_64</arch><arch>aarch64</arch><arch>i586</arch>
            </repository></project>"#,
        ),
        (
            "/source/Base/_meta",
            r#"<project><repository name="standard">
                <path project="Origin" repository="standard"/>
                <arch>x86_64</arch><arch>aarch64</arch><arch>i586</arch>
            </repository></project>"#,
        ),
        (
            "/source/Core/_meta",
            r#"<project>
                <build>
                    <disable arch="aarch64"/>
                    <disable repository="zeta" arch="x86_64"/>
                    <enable repository="zeta"/>
                </build>
                <publish><enable repository="alpha"/><disable/></publish>
                <useforbuild><disable arch="i586"/></useforbuild>
                <debuginfo><enable repository="alpha" arch="aarch64"/></debuginfo>
                <check>
                    <disable arch="aarch64"/>
                    <enable repository="zeta"/>
                    <disable repository="zeta" arch="x86_64"/>
                </check>
                <repository name="zeta">
                    <path project="Base" repository="standard"/>
                    <arch>x86_64</arch><arch>aarch64</arch>
                </repository>
                <repository name="alpha">
                    <path project="Base" repository="standard"/>
                    <arch>i586</arch><arch>aarch64</arch>
                </repository>
            </project>"#,
        ),
        (
            "/source/Origin/_config",
            "Type: spec\n%ifarch x86_64 aarch64\nBuildFlags: debuginfo\n%endif\n",
        ),
        (
            "/source/Base/_config",
            "%ifarch aarch64\nBuildFlags: debuginfo:0\n%endif\n",
        ),
    ] {
        put_source_fixture(&api, path, content).await;
    }
    let baseline = read_baseline(&api, &admin, CORE_BASELINE).await;
    assert_eq!(
        baseline["targets"],
        json!([
            {
                "repository": "zeta", "arch": "x86_64",
                "build": project_flag("disable", Some("zeta"), Some("x86_64")),
                "publish": project_flag("disable", None, None),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": baseline_flag(Some("enable"), "config"),
                "check": project_flag("disable", Some("zeta"), Some("x86_64")),
            },
            {
                "repository": "zeta", "arch": "aarch64",
                "build": project_flag("enable", Some("zeta"), None),
                "publish": project_flag("disable", None, None),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": baseline_flag(Some("disable"), "config"),
                "check": project_flag("enable", Some("zeta"), None),
            },
            {
                "repository": "alpha", "arch": "i586",
                "build": baseline_flag(Some("enable"), "default"),
                "publish": project_flag("enable", Some("alpha"), None),
                "useforbuild": project_flag("disable", None, Some("i586")),
                "debuginfo": baseline_flag(Some("disable"), "default"),
                "check": baseline_flag(Some("enable"), "default"),
            },
            {
                "repository": "alpha", "arch": "aarch64",
                "build": project_flag("disable", None, Some("aarch64")),
                "publish": project_flag("enable", Some("alpha"), None),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": project_flag("enable", Some("alpha"), Some("aarch64")),
                "check": project_flag("disable", None, Some("aarch64")),
            },
        ])
    );
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_disable_wins_same_scope_in_both_rule_orders() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    put_source_fixture(
        &api,
        "/source/Core/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository></project>"#,
    )
    .await;
    // Metadata writes forbid duplicate scopes; seed both legacy orders in this
    // test's isolated database to exercise the read path with conflicting rules.
    sqlx::raw_sql(
        "ALTER TABLE flags DROP CONSTRAINT flags_scope_key;
         INSERT INTO flags (project_id, kind, state, repository, arch, position)
         SELECT projects.id, kinds.kind, r.state, 'standard', r.arch, r.position
         FROM projects CROSS JOIN (VALUES ('build'), ('check')) AS kinds(kind)
         CROSS JOIN (VALUES
             ('enable', 'x86_64', 0), ('disable', 'x86_64', 1),
             ('disable', 'aarch64', 2), ('enable', 'aarch64', 3)
         ) AS r(state, arch, position)
         WHERE projects.name = 'Core';",
    )
    .execute(api.db().pool())
    .await
    .expect("seed same-scope project flags in both orders");

    let baseline = read_baseline(&api, &admin, CORE_BASELINE).await;
    for (index, arch) in ["x86_64", "aarch64"].into_iter().enumerate() {
        assert_eq!(baseline["targets"][index]["arch"], arch);
        for kind in ["build", "check"] {
            assert_eq!(
                baseline["targets"][index][kind],
                project_flag("disable", Some("standard"), Some(arch))
            );
        }
    }
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_handles_empty_targets_and_both_maintenance_build_defaults() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    put_source_fixture(&api, "/source/Core/_meta", "<project/>").await;
    assert_eq!(
        read_baseline(&api, &admin, CORE_BASELINE).await["targets"],
        json!([])
    );
    for (rules, x86_build, arm_build) in [
        (
            "",
            baseline_flag(Some("disable"), "default"),
            baseline_flag(Some("disable"), "default"),
        ),
        (
            r#"<build><disable arch="x86_64"/></build>"#,
            project_flag("disable", None, Some("x86_64")),
            baseline_flag(Some("enable"), "default"),
        ),
    ] {
        put_source_fixture(
            &api,
            "/source/Maintenance/_meta",
            format!(
                r#"<project kind="maintenance_release">{rules}
                    <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
                </project>"#
            ),
        )
        .await;
        put_source_fixture(
            &api,
            "/source/Maintenance/_config",
            "Type: spec\nBuildFlags: debuginfo check:0\n",
        )
        .await;
        let baseline = read_baseline(
            &api,
            &admin,
            "/ui-api/v1/projects/Maintenance/flag-baseline",
        )
        .await;
        for (index, expected) in [x86_build, arm_build].into_iter().enumerate() {
            let row = &baseline["targets"][index];
            assert_eq!(row["build"], expected);
            assert_eq!(row["publish"], baseline_flag(Some("enable"), "default"));
            assert_eq!(row["useforbuild"], baseline_flag(Some("enable"), "default"));
            assert_eq!(row["debuginfo"], baseline_flag(Some("enable"), "config"));
            assert_eq!(row["check"], baseline_flag(Some("enable"), "default"));
        }
    }
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_conceals_hidden_root_and_ignores_hidden_config_revisions() {
    const HIDDEN_BASELINE: &str = "/ui-api/v1/projects/HiddenOrigin/flag-baseline";
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    let missing = bob.request_get(&api, HIDDEN_BASELINE).await;
    problem(&missing, StatusCode::NOT_FOUND);
    for (path, content) in [
        (
            "/source/HiddenOrigin/_meta",
            r#"<project><access><disable/></access>
                <repository name="secret"><arch>x86_64</arch></repository>
            </project>"#,
        ),
        (
            "/source/Core/_meta",
            r#"<project><publish><disable/></publish>
                <repository name="standard">
                    <path project="HiddenOrigin" repository="secret"/>
                    <arch>x86_64</arch>
                </repository>
            </project>"#,
        ),
        ("/source/Core/_config", "Type: spec\n"),
    ] {
        put_source_fixture(&api, path, content).await;
    }
    let denied = bob.request_get(&api, HIDDEN_BASELINE).await;
    problem(&denied, StatusCode::NOT_FOUND);
    assert_eq!(json_body(&missing), json_body(&denied));

    let mut restricted = None;
    for state in ["enable", "disable"] {
        let switch = if state == "enable" { "1" } else { "0" };
        put_source_fixture(
            &api,
            "/source/HiddenOrigin/_config",
            format!("Type: spec\nBuildFlags: debuginfo:{switch}\n"),
        )
        .await;
        let visible = read_baseline(&api, &admin, CORE_BASELINE).await;
        assert_eq!(
            visible["targets"][0]["debuginfo"],
            baseline_flag(Some(state), "config")
        );
        let current = read_baseline(&api, &bob, CORE_BASELINE).await;
        assert_eq!(
            current["targets"],
            json!([{
                "repository": "standard", "arch": "x86_64",
                "build": baseline_flag(Some("enable"), "default"),
                "publish": project_flag("disable", None, None),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": baseline_flag(None, "unavailable"),
                "check": baseline_flag(Some("enable"), "default"),
            }])
        );
        assert!(!current.to_string().contains("HiddenOrigin"));
        assert!(!current.to_string().contains("secret"));
        if let Some(previous) = &restricted {
            assert_eq!(&current, previous);
        }
        restricted = Some(current);
    }
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_leaves_only_config_dependent_flags_unavailable() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    put_source_fixture(
        &api,
        "/source/Core/_meta",
        r#"<project>
            <debuginfo><enable arch="aarch64"/></debuginfo>
            <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
        </project>"#,
    )
    .await;
    let missing = read_baseline(&api, &admin, CORE_BASELINE).await;
    assert_eq!(
        missing["targets"],
        json!([
            {
                "repository": "standard", "arch": "x86_64",
                "build": baseline_flag(Some("enable"), "default"),
                "publish": baseline_flag(Some("enable"), "default"),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": baseline_flag(None, "unavailable"),
                "check": baseline_flag(Some("enable"), "default"),
            },
            {
                "repository": "standard", "arch": "aarch64",
                "build": baseline_flag(Some("enable"), "default"),
                "publish": baseline_flag(Some("enable"), "default"),
                "useforbuild": baseline_flag(Some("enable"), "default"),
                "debuginfo": project_flag("enable", None, Some("aarch64")),
                "check": baseline_flag(Some("enable"), "default"),
            },
        ])
    );
    for invalid in [
        "Type: spec\nBuildFlags: debuginfo\nFromScratch:\n",
        "Type: spec\nBuildFlags: debuginfo\n%ifarch aarch64\nType: dsc\n%endif\n",
    ] {
        put_source_fixture(&api, "/source/Core/_config", invalid).await;
        let baseline = read_baseline(&api, &admin, CORE_BASELINE).await;
        assert_eq!(baseline["targets"], missing["targets"], "{invalid}");
    }
    put_source_fixture(
        &api,
        "/source/Origin/_meta",
        r#"<project><repository name="host"><arch>aarch64</arch></repository></project>"#,
    )
    .await;
    put_source_fixture(
        &api,
        "/source/Core/_config",
        "Type: spec\nBuildFlags: debuginfo\n",
    )
    .await;
    for dependency in ["path", "hostsystem"] {
        put_source_fixture(
            &api,
            "/source/Core/_meta",
            format!(
                r#"<project><debuginfo><enable arch="aarch64"/></debuginfo>
                    <repository name="standard">
                        <{dependency} project="Origin" repository="host"/>
                        <arch>x86_64</arch><arch>aarch64</arch>
                    </repository></project>"#
            ),
        )
        .await;
        let baseline = read_baseline(&api, &admin, CORE_BASELINE).await;
        assert_eq!(baseline["targets"], missing["targets"]);
    }
    api.close().await;
}

#[tokio::test]
async fn flag_baseline_refreshes_upstream_config_without_affecting_package_etags() {
    let api = SourceApi::configured(None, |api, _| api.with_check_writes(true)).await;
    let admin = Browser::login(&api, ADMIN).await;
    let alice = Browser::login(&api, ALICE).await;
    for (path, content) in [
        (
            "/source/Base/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/source/Core/_meta",
            r#"<project><repository name="standard">
                <path project="Base" repository="standard"/><arch>x86_64</arch>
            </repository></project>"#,
        ),
        (
            "/source/Core/pkg/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        (
            "/source/Base/_config",
            "Type: spec\nBuildFlags: debuginfo:0\n",
        ),
    ] {
        put_source_fixture(&api, path, content).await;
    }
    let original_package = alice.get(&api, PACKAGE_FLAGS).await;
    let original_baseline = read_baseline(&api, &alice, CORE_BASELINE).await;
    assert_eq!(
        original_baseline["targets"][0]["debuginfo"],
        baseline_flag(Some("disable"), "config")
    );
    assert_eq!(
        read_baseline(&api, &alice, CORE_BASELINE).await,
        original_baseline
    );
    put_source_fixture(
        &api,
        "/source/Base/_config",
        "Type: spec\nBuildFlags: debuginfo\n",
    )
    .await;
    let refreshed = read_baseline(&api, &alice, CORE_BASELINE).await;
    assert_ne!(refreshed["version"], original_baseline["version"]);
    assert_eq!(
        refreshed["targets"][0]["debuginfo"],
        baseline_flag(Some("enable"), "config")
    );
    put_source_fixture(
        &api,
        "/source/Base/_config",
        "Type: spec\nBuildFlags: debuginfo\n# Same switch, new configuration revision.\n",
    )
    .await;
    let baseline = read_baseline(&api, &alice, CORE_BASELINE).await;
    assert_ne!(baseline["version"], refreshed["version"]);
    assert_eq!(baseline["targets"], refreshed["targets"]);

    let rules =
        json!({"flags":[{"kind":"debuginfo","state":"disable","repository":null,"arch":null}]});
    let saved = api
        .send(alice.put(PACKAGE_FLAGS, tag(&original_package), &rules))
        .await;
    saved.assert_status(StatusCode::OK);
    assert_ne!(tag(&saved), tag(&original_package));
    assert_eq!(json_body(&saved), rules);
    assert_eq!(read_baseline(&api, &alice, CORE_BASELINE).await, baseline);

    let stale = api
        .send(alice.put(PACKAGE_FLAGS, tag(&original_package), &json!({"flags":[]})))
        .await;
    problem(&stale, StatusCode::PRECONDITION_FAILED);
    let package = alice.get(&api, PACKAGE_FLAGS).await;
    assert_eq!(tag(&package), tag(&saved));
    assert_eq!(json_body(&package), rules);
    assert_eq!(read_baseline(&api, &alice, CORE_BASELINE).await, baseline);
    let project = admin.get(&api, PROJECT_FLAGS).await;
    let check = json!({"flags":[{"kind":"check","state":"disable"}]});
    api.send(admin.put_flags_v2(PROJECT_FLAGS, tag(&project), &check))
        .await
        .assert_status(StatusCode::OK);
    let changed = read_baseline(&api, &alice, CORE_BASELINE).await;
    assert_ne!(changed["version"], baseline["version"]);
    let mut targets = baseline["targets"].clone();
    targets[0]["check"] = project_flag("disable", None, None);
    assert_eq!(changed["targets"], targets);
    assert_eq!(tag(&alice.get(&api, PACKAGE_FLAGS).await), tag(&saved));
    api.close().await;
}
