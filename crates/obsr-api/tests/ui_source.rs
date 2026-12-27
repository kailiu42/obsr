#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, SourceApi};

const PROJECTS: &str = "/ui-api/v1/projects";
const PROJECT: &str = "/ui-api/v1/projects/Demo";
const PACKAGE: &str = "/ui-api/v1/projects/Demo/packages/app";
const LINK: &str = "/ui-api/v1/projects/Demo/packages/linked";

async fn put(api: &SourceApi, path: &str, content: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), content)
        .await
        .assert_ok();
}

async fn commit(api: &SourceApi, path: &str, content: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), content)
        .await
        .assert_status(StatusCode::OK);
}

async fn get(api: &SourceApi, path: &str) -> Value {
    let reply = api.call(Method::GET, path, None, "").await;
    reply.assert_status(StatusCode::OK);
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&reply.body).expect("UI source JSON")
}

async fn problem(api: &SourceApi, path: &str, status: StatusCode) {
    let reply = api.call(Method::GET, path, None, "").await;
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&reply.body).expect("Problem JSON");
    assert_eq!(body["status"], status.as_u16());
}

#[tokio::test]
async fn browse_visible_projects_and_packages_and_report_edit_permissions() {
    let api = SourceApi::start().await;
    put(
        &api,
        "/source/Base/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put(&api, "/source/Demo/_meta", r#"<project>
        <title>Demo title</title><description>Demo description</description>
        <url>https://example.org</url>
        <repository name="testing"><path project="Base" repository="standard"/><arch>x86_64</arch></repository>
    </project>"#).await;
    put(&api, "/source/Demo/app/_meta", r#"<package>
        <title>Application</title><description>Test package</description><url>https://example.org/app</url>
    </package>"#).await;
    put(
        &api,
        "/source/DemoHidden/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    put(&api, "/source/DemoHidden/app/_meta", "<package/>").await;
    put(
        &api,
        "/source/DemoTools/_meta",
        "<project><lock><enable/></lock></project>",
    )
    .await;

    let page = get(&api, &format!("{PROJECTS}?q=dEmO&limit=1")).await;
    assert_eq!(page["items"].as_array().expect("page").len(), 1);
    assert_eq!(page["items"][0]["name"], "Demo");
    let cursor = page["next_cursor"].as_str().expect("second page cursor");
    let last = get(&api, &format!("{PROJECTS}?q=dEmO&cursor={cursor}&limit=1")).await;
    assert_eq!(last["items"][0]["name"], "DemoTools");
    assert_eq!(last.get("next_cursor"), Some(&Value::Null));
    for suffix in [
        "",
        "/packages",
        "/packages/app",
        "/packages/app/files",
        "/packages/app/revisions",
    ] {
        problem(
            &api,
            &format!("{PROJECTS}/DemoHidden{suffix}"),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    for query in ["limit=0", "limit=501", "limit=bad", "all=maybe", "q=%00"] {
        problem(
            &api,
            &format!("{PROJECTS}?{query}"),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    let mut detail = get(&api, PROJECT).await;
    let meta = api
        .call(Method::GET, &format!("{PROJECT}/meta"), None, "")
        .await;
    meta.assert_status(StatusCode::OK);
    assert_eq!(
        detail
            .as_object_mut()
            .expect("project detail")
            .remove("meta_etag"),
        Some(json!(
            meta.headers[header::ETAG].to_str().expect("meta ETag")
        ))
    );
    assert_eq!(
        detail,
        json!({
            "name":"Demo", "title":"Demo title", "description":"Demo description", "url":"https://example.org",
            "locked":false, "repositories":[{"name":"testing", "archs":["x86_64"], "paths":[{"project":"Base","repository":"standard"}]}],
            "permissions":{"edit_meta":false,"edit_prjconf":false,"create_package":false,"create_subproject":false,"rebuild":false,"delete":false}
        })
    );
    let list = get(&api, &format!("{PROJECT}/packages")).await;
    assert_eq!(list["items"][0]["name"], "app");
    assert_eq!(
        get(&api, PACKAGE).await,
        json!({
            "name":"app", "title":"Application", "description":"Test package", "url":"https://example.org/app",
            "current":null, "linkinfo":null, "permissions":{"edit_meta":false,"source_access":true,"edit_sources":false,"rebuild":false,"delete":false}
        })
    );

    let cookie = api.session(ADMIN).await;
    for (path, locked) in [(PROJECT, false), ("/ui-api/v1/projects/DemoTools", true)] {
        let request = Request::get(path)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("authenticated request");
        let reply = api.send(request).await;
        reply.assert_status(StatusCode::OK);
        let body: Value = serde_json::from_slice(&reply.body).expect("project");
        assert_eq!(body["locked"], locked);
        assert_eq!(
            body["permissions"],
            json!({"edit_meta":!locked,"edit_prjconf":!locked,"create_package":!locked,"create_subproject":true,"rebuild":!locked,"delete":!locked})
        );
    }
    for editable in [true, false] {
        if !editable {
            api.call(Method::POST, "/source/Demo/app?cmd=lock", Some(ADMIN), "")
                .await
                .assert_ok();
        }
        let reply = api
            .send(
                Request::get(PACKAGE)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("authenticated package request"),
            )
            .await;
        reply.assert_status(StatusCode::OK);
        let body: Value = serde_json::from_slice(&reply.body).expect("package");
        assert_eq!(body["permissions"]["delete"], editable);
    }
    api.close().await;
}

#[tokio::test]
async fn committed_revisions_files_and_links_respect_source_protection() {
    let api = SourceApi::start().await;
    put(&api, "/source/Demo/_meta", "<project/>").await;
    put(&api, "/source/Demo/app/_meta", "<package/>").await;
    put(&api, "/source/Demo/linked/_meta", "<package/>").await;
    commit(&api, "/source/Demo/app/foo?comment=first", "abc").await;
    commit(&api, "/source/Demo/app/foo?comment=second", "abcd").await;
    commit(&api, "/source/Demo/app/bar?comment=third", "xyz").await;
    commit(
        &api,
        "/source/Demo/linked/_link",
        r#"<link package="app"/>"#,
    )
    .await;
    let detail = get(&api, PACKAGE).await;
    let head = &detail["current"];
    assert_eq!(head["rev"], 3);
    assert_eq!(head["comment"], "third");
    assert_eq!(head["user"], "admin");
    assert!(head["time"].as_i64().is_some_and(|time| time > 0));
    let first = get(&api, &format!("{PACKAGE}/revisions?limit=2")).await;
    assert_eq!(&first["items"][0], head);
    assert_eq!(first["items"][1]["rev"], 2);
    assert_eq!(first["next_before"], 2);
    let last = get(&api, &format!("{PACKAGE}/revisions?before=2&limit=2")).await;
    assert_eq!(last["items"].as_array().expect("last page").len(), 1);
    assert_eq!(last["items"][0]["comment"], "first");
    assert_eq!(last.get("next_before"), Some(&Value::Null));
    assert_eq!(
        get(&api, &format!("{PACKAGE}/revisions?before=1")).await,
        json!({"items":[],"next_before":null})
    );
    problem(
        &api,
        &format!("{PACKAGE}/revisions?limit=0"),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let earlier = get(&api, &format!("{PACKAGE}/files?rev=1")).await;
    assert_eq!(earlier["rev"], "1");
    assert_eq!(earlier["srcmd5"], last["items"][0]["srcmd5"]);
    let missing = api
        .call(Method::GET, &format!("{PACKAGE}/files?rev=999"), None, "")
        .await;
    missing.assert_status(StatusCode::NOT_FOUND);
    assert_eq!(
        missing.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&missing.body).expect("Problem JSON");
    assert_eq!(body["code"], "unknown_revision");
    let file = &earlier["files"][0];
    assert_eq!(file["name"], "foo");
    assert_eq!(file["md5"], "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(file["size"], 3);
    assert!(file["mtime"].is_u64());
    let listing = get(&api, &format!("{PACKAGE}/files")).await;
    assert_eq!(listing["srcmd5"], head["srcmd5"]);
    assert_eq!(listing["vrev"], head["vrev"]);
    let link = get(&api, LINK).await;
    assert_eq!(link["linkinfo"]["package"], "app");
    let expanded = get(&api, &format!("{LINK}/files?rev=latest&expand=true")).await;
    assert_eq!(expanded["files"][0]["name"], "bar");
    assert_eq!(expanded["files"][1]["name"], "foo");
    assert_eq!(expanded["files"][1]["md5"], listing["files"][1]["md5"]);
    assert_eq!(expanded["linkinfo"]["srcmd5"], head["srcmd5"]);
    assert_eq!(expanded["srcmd5"], link["linkinfo"]["xsrcmd5"]);

    put(
        &api,
        "/source/Demo/app/_meta",
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await;
    let protected = get(&api, PACKAGE).await;
    assert_eq!(protected["permissions"]["source_access"], false);
    assert_eq!(protected.get("current"), Some(&Value::Null));
    assert_eq!(get(&api, LINK).await.get("linkinfo"), Some(&Value::Null));
    for path in [
        format!("{PACKAGE}/files"),
        format!("{PACKAGE}/files/foo"),
        format!("{PACKAGE}/revisions"),
        format!("{LINK}/files?expand=true"),
        format!("{LINK}/files/foo?expand=true"),
        format!(
            "{LINK}/files?rev={}",
            expanded["srcmd5"].as_str().expect("expanded digest")
        ),
    ] {
        problem(&api, &path, StatusCode::FORBIDDEN).await;
    }

    api.call(Method::DELETE, "/source/Demo/app", Some(ADMIN), "")
        .await
        .assert_ok();
    let broken = get(&api, LINK).await;
    let error = "Demo/app: package 'app' does not exist";
    assert_eq!(broken["linkinfo"]["error"], error);
    assert_eq!(broken["current"], link["current"]);
    let local = get(&api, &format!("{LINK}/files?rev=1")).await;
    assert_eq!(local["linkinfo"]["error"], error);
    assert_eq!(local["srcmd5"], broken["current"]["srcmd5"]);
    let files = local["files"].as_array().expect("local files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "_link");
    api.close().await;
}

#[tokio::test]
async fn lists_projects_with_titles() {
    let api = SourceApi::start().await;
    for name in ["One", "Two", "home:admin"] {
        put(
            &api,
            &format!("/source/{name}/_meta"),
            "<project><title>Library</title></project>",
        )
        .await;
    }
    put(
        &api,
        "/source/Secret/_meta",
        "<project><title>Library</title><access><disable/></access></project>",
    )
    .await;
    let first = get(&api, &format!("{PROJECTS}?q=ibR&limit=1")).await;
    assert_eq!(first["items"], json!([{"name":"One","title":"Library"}]));
    let cursor = first["next_cursor"].as_str().expect("project cursor");
    put(
        &api,
        "/source/Before/_meta",
        "<project><title>Library</title></project>",
    )
    .await;
    let last = get(&api, &format!("{PROJECTS}?q=ibR&cursor={cursor}")).await;
    assert_eq!(
        last,
        json!({"items":[{"name":"Two","title":"Library"}],"next_cursor":null})
    );
    let all = get(&api, &format!("{PROJECTS}?q=ibR&cursor={cursor}&all=true")).await;
    assert_eq!(
        all["items"],
        json!([{"name":"Two","title":"Library"},{"name":"home:admin","title":"Library"}])
    );
    api.close().await;
}

#[tokio::test]
async fn package_listing_paginates_and_filters_live_packages_only_when_requested() {
    const PACKAGES: &str = "/ui-api/v1/projects/Demo/packages";
    let api = SourceApi::start().await;
    for project in ["Demo", "Other", "Empty"] {
        put(&api, &format!("/source/{project}/_meta"), "<project/>").await;
    }
    const TITLE: &str = "<package><title>Application 100%_Ready</title></package>";
    put(&api, "/source/Demo/app/_meta", TITLE).await;
    put(&api, "/source/Demo/deleted/_meta", TITLE).await;
    put(&api, "/source/Other/app/_meta", TITLE).await;
    put(
        &api,
        "/source/Hidden/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    put(&api, "/source/Hidden/app/_meta", TITLE).await;
    api.call(Method::DELETE, "/source/Demo/deleted", Some(ADMIN), "")
        .await
        .assert_ok();

    let mut items = vec![json!({"name":"app","title":"Application 100%_Ready"})];
    for i in 0..51 {
        let name = format!("pkg{i:02}");
        let (meta, title) = if i == 0 {
            (
                "<package><title>Application 100XXReady</title></package>",
                "Application 100XXReady",
            )
        } else {
            ("<package/>", "")
        };
        put(&api, &format!("/source/Demo/{name}/_meta"), meta).await;
        items.push(json!({"name":name,"title":title}));
    }

    for suffix in ["", "?unrelated=1"] {
        assert_eq!(
            get(&api, &format!("{PACKAGES}{suffix}")).await,
            json!({"items":items})
        );
    }

    for (query, start, end, total) in [
        ("q=", 0, 50, 52),
        ("q=%20%09", 0, 50, 52),
        ("limit=1", 0, 1, 52),
        ("limit=500", 0, 52, 52),
        ("offset=50", 50, 52, 52),
        ("offset=52", 52, 52, 52),
        ("q=%20pKg5%20", 51, 52, 1),
        ("q=aPpLiCaTiOn&limit=1&offset=1", 1, 2, 2),
        ("q=aPpLiCaTiOn&offset=2", 2, 2, 2),
        ("q=%25", 0, 1, 1),
        ("q=_", 0, 1, 1),
        ("q=%20%25_ReAdY%20", 0, 1, 1),
        ("q=missing", 0, 0, 0),
    ] {
        assert_eq!(
            get(&api, &format!("{PACKAGES}?{query}")).await,
            json!({"items":items[start..end],"total":total,"project_total":52}),
            "{query}"
        );
    }
    assert_eq!(
        get(&api, "/ui-api/v1/projects/Empty/packages?offset=0").await,
        json!({"items":[],"total":0,"project_total":0})
    );

    for query in [
        "limit=0",
        "limit=501",
        "limit=bad",
        "limit=65536",
        "offset=-1",
        "offset=bad",
        "offset=9223372036854775808",
        "q=%00",
    ] {
        problem(
            &api,
            &format!("{PACKAGES}?{query}"),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for query in ["q=app", "limit=bad"] {
        let reply = api
            .call(
                Method::GET,
                &format!("/ui-api/v1/projects/Hidden/packages?{query}"),
                None,
                "",
            )
            .await;
        reply.assert_status(StatusCode::NOT_FOUND);
        assert_eq!(
            reply.headers[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body: Value = serde_json::from_slice(&reply.body).expect("Problem JSON");
        assert_eq!(body["status"], 404);
        assert!(body.get("total").is_none());
        assert!(body.get("project_total").is_none());
    }
    api.close().await;
}
