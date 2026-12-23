#![allow(dead_code)]

#[path = "support/source.rs"]
mod support;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use obsr_backend::testing::{TestLayerCommit, TestLayerFile};
use obsr_model::types::ProjectName;
use serde_json::Value;
use time::OffsetDateTime;

use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const UI: &str = "/ui-api/v1/projects";
const PERSON: &str = concat!(
    r#"<person userid="alice" role="maintainer"/>"#,
    r#"<person userid="alice" role="reader"/>"#,
);
const SCM: &str = "<scmsync>https://git.example.invalid/recipes.git?subdir=meta#main</scmsync>";
const REPOSITORY: &str = r#"<repository name="layer"/>"#;
const SOURCE_PROTECTED: &str = "<sourceaccess><disable/></sourceaccess>";
const LAYOUT: TestLayerFile<'static> = file("meta/conf/layer.conf", b"# fixture layout\n");

const fn file<'a>(path: &'a str, content: &'a [u8]) -> TestLayerFile<'a> {
    TestLayerFile {
        path,
        content,
        executable: false,
    }
}

fn commit(message: &str) -> TestLayerCommit<'_> {
    TestLayerCommit {
        author: "Browser Fixture <fixture@example.invalid>",
        authored_at: OffsetDateTime::UNIX_EPOCH,
        message,
    }
}

async fn setup(api: &SourceApi, project: &str, flags: &str) -> ProjectName {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        &format!("/source/{project}/_meta"),
        Some(ADMIN),
        format!("<project>{PERSON}{flags}</project>"),
    )
    .await
    .assert_ok();
    api.call(
        Method::POST,
        &format!("/source/{project}/_yocto?cmd=setrole&role=layer"),
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        &format!("/source/{project}/_meta"),
        Some(ALICE),
        format!("<project>{PERSON}{flags}{REPOSITORY}{SCM}</project>"),
    )
    .await
    .assert_ok();
    project.parse().expect("project name")
}

fn request(method: Method, path: &str, cookie: Option<&str>, range: Option<&str>) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(range) = range {
        request = request.header(header::RANGE, range);
    }
    request.body(Body::empty()).expect("layer browser request")
}

async fn get(api: &SourceApi, path: &str, cookie: Option<&str>) -> TestResponse {
    api.send(request(Method::GET, path, cookie, None)).await
}

fn json(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    serde_json::from_slice(&response.body).expect("layer browser JSON")
}

fn binary_headers(headers: &HeaderMap) {
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::ACCEPT_RANGES], "bytes");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn browser_paginates_and_reads_confined_immutable_trees_files_and_diffs() {
    let api = SourceApi::start().await;
    let project = setup(&api, "Public", "").await;
    let other = setup(&api, "Other", "").await;
    let previous = api
        .store()
        .publish_layer(
            &project,
            &[
                LAYOUT,
                file("meta/recipes/example_1.bb", b"old line\n"),
                file("meta/data", b"\0old"),
                file("outside", b"outside layer"),
            ],
            commit("previous"),
        )
        .await;
    let current = api
        .store()
        .publish_layer(
            &project,
            &[
                LAYOUT,
                file("meta/recipes/example_1.bb", b"new line\n"),
                file("meta/data", b"\0new"),
                file("outside", b"still outside"),
            ],
            commit("current"),
        )
        .await;
    let other_snapshot = api
        .store()
        .publish_layer(&other, &[LAYOUT], commit("other"))
        .await;

    let list = format!("{UI}/Public/layer/snapshots");
    let response = json(
        &get(&api, &format!("{list}?limit=1"), None).await,
        StatusCode::OK,
    );
    assert_eq!(response["items"][0]["id"], current.id);
    assert_eq!(response["items"][0]["commit_sha"], current.commit.as_str());
    assert_eq!(response["items"][0]["subdir"], "meta");
    assert_eq!(response["next_before"], current.id);
    let response = json(
        &get(&api, &format!("{list}?limit=1&before={}", current.id), None).await,
        StatusCode::OK,
    );
    assert_eq!(response["items"][0]["id"], previous.id);
    assert!(response["next_before"].is_null());
    get(&api, &format!("{list}?limit=501"), None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let tree = format!("{list}/{}/tree", current.id);
    let root = json(&get(&api, &tree, None).await, StatusCode::OK);
    let paths: Vec<_> = root["entries"]
        .as_array()
        .expect("root entries")
        .iter()
        .map(|entry| entry["path"].as_str().expect("entry path"))
        .collect();
    assert_eq!(paths, ["conf", "data", "recipes"]);
    assert_eq!(root["truncated"], false);
    let listing = json(
        &get(&api, &format!("{tree}?path=recipes"), None).await,
        StatusCode::OK,
    );
    assert_eq!(listing["entries"][0]["path"], "recipes/example_1.bb");
    assert_eq!(listing["entries"][0]["kind"], "file");
    assert_eq!(listing["entries"][0]["size"], 9);
    get(&api, &format!("{tree}?path=outside"), None)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    get(&api, &format!("{tree}?path=recipes%2F.."), None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    get(&api, &format!("{list}/{}/tree", other_snapshot.id), None)
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let file = format!("{list}/{}/file?path=recipes%2Fexample_1.bb", current.id);
    let partial = api
        .send(request(Method::GET, &file, None, Some("bytes=0-2")))
        .await;
    partial.assert_status(StatusCode::PARTIAL_CONTENT);
    binary_headers(&partial.headers);
    assert_eq!(partial.headers[header::CONTENT_RANGE], "bytes 0-2/9");
    assert_eq!(partial.body.as_ref(), b"new");
    let head = api.send(request(Method::HEAD, &file, None, None)).await;
    head.assert_status(StatusCode::OK);
    binary_headers(&head.headers);
    assert_eq!(head.headers[header::CONTENT_LENGTH], "9");
    assert_eq!(head.headers[header::ETAG], partial.headers[header::ETAG]);
    assert!(head.body.is_empty());
    let range_error = api
        .send(request(Method::GET, &file, None, Some("bytes=90-")))
        .await;
    range_error.assert_status(StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(range_error.headers[header::CONTENT_RANGE], "bytes */9");
    get(
        &api,
        &format!("{list}/{}/file?path=data", other_snapshot.id),
        None,
    )
    .await
    .assert_status(StatusCode::NOT_FOUND);

    let diff = format!(
        "{UI}/Public/layer/diff?from={}&to={}",
        previous.id, current.id
    );
    let summary = json(&get(&api, &diff, None).await, StatusCode::OK);
    assert_eq!(
        summary["changes"],
        serde_json::json!([
            {"path": "data", "kind": "modified"},
            {"path": "recipes/example_1.bb", "kind": "modified"}
        ])
    );
    assert_eq!(summary["truncated"], false);
    let text = json(
        &get(&api, &format!("{diff}&path=recipes%2Fexample_1.bb"), None).await,
        StatusCode::OK,
    );
    assert_eq!(text["kind"], "text");
    let patch = text["patch"].as_str().expect("text diff");
    assert!(
        patch.contains("-old line\n") && patch.contains("+new line\n"),
        "{patch}"
    );
    let binary = json(
        &get(&api, &format!("{diff}&path=data"), None).await,
        StatusCode::OK,
    );
    assert_eq!(binary, serde_json::json!({"kind": "binary"}));
    get(&api, &format!("{diff}&path=%2E%2E%2Foutside"), None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    for (from, to) in [
        (other_snapshot.id, current.id),
        (current.id, other_snapshot.id),
    ] {
        get(
            &api,
            &format!("{UI}/Public/layer/diff?from={from}&to={to}"),
            None,
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
    }
    api.close().await;
}

#[tokio::test]
async fn browser_requires_project_source_access_and_flat_reads_share_layer_projection() {
    let api = SourceApi::start().await;
    let project = setup(&api, "Protected", SOURCE_PROTECTED).await;
    setup(&api, "Hidden", "<access><disable/></access>").await;
    let snapshot = api
        .store()
        .publish_layer(
            &project,
            &[
                LAYOUT,
                file("meta/a/item_1.bb", b"owned by a\n"),
                file("meta/b/item_1.bb", b"owned by b\n"),
            ],
            commit("protected"),
        )
        .await;

    let alice = api.session(ALICE).await;
    let admin = api.session(ADMIN).await;
    let bob = api.session(BOB).await;
    let list = format!("{UI}/Protected/layer/snapshots");
    let package = format!("{UI}/Protected/packages/item");
    for cookie in [None, Some(bob.as_str())] {
        get(&api, &format!("{UI}/Hidden/layer/snapshots"), cookie)
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    get(&api, &format!("{UI}/Hidden/layer/snapshots"), Some(&alice))
        .await
        .assert_status(StatusCode::OK);
    for path in [
        list.clone(),
        format!("{list}/{}/tree", snapshot.id),
        format!("{list}/{}/file?path=a%2Fitem_1.bb", snapshot.id),
        format!(
            "{UI}/Protected/layer/diff?from={}&to={}",
            snapshot.id, snapshot.id
        ),
        format!("{package}/files"),
        format!("{package}/files/a%252Fitem_1.bb"),
    ] {
        for cookie in [None, Some(bob.as_str())] {
            get(&api, &path, cookie)
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        for cookie in [&alice, &admin] {
            get(&api, &path, Some(cookie))
                .await
                .assert_status(StatusCode::OK);
        }
    }
    let listing = json(
        &get(
            &api,
            &format!("{package}/files?rev={}", snapshot.commit),
            Some(&alice),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(listing["rev"], snapshot.commit.as_str());
    assert_eq!(listing["files"][0]["name"], "a%2Fitem_1.bb");
    assert_eq!(listing["files"][1]["name"], "b%2Fitem_1.bb");
    let part = api
        .send(request(
            Method::GET,
            &format!("{package}/files/b%252Fitem_1.bb"),
            Some(&alice),
            Some("bytes=-2"),
        ))
        .await;
    part.assert_status(StatusCode::PARTIAL_CONTENT);
    binary_headers(&part.headers);
    assert_eq!(part.body.as_ref(), b"b\n");
    let revisions = json(
        &get(&api, &format!("{package}/revisions"), Some(&alice)).await,
        StatusCode::OK,
    );
    assert_eq!(revisions["items"], serde_json::json!([]));
    let details = json(&get(&api, &package, Some(&alice)).await, StatusCode::OK);
    assert_eq!(details["permissions"]["edit_meta"], true);
    assert_eq!(details["permissions"]["edit_sources"], false);
    assert_eq!(details["permissions"]["delete"], false);
    let details = json(
        &get(&api, &format!("{UI}/Protected"), Some(&alice)).await,
        StatusCode::OK,
    );
    assert_eq!(details["permissions"]["create_package"], false);
    assert_eq!(details["permissions"]["delete"], true);
    api.close().await;
}

#[tokio::test]
async fn browser_caps_tree_and_diff_collections_without_hiding_the_truncation() {
    let api = SourceApi::start().await;
    let project = setup(&api, "Large", "").await;
    let old = api
        .store()
        .publish_layer(&project, &[LAYOUT], commit("before bulk files"))
        .await;
    let paths: Vec<_> = (0..10_001)
        .map(|n| format!("meta/bulk/file-{n:05}"))
        .collect();
    let mut files = vec![LAYOUT];
    files.extend(paths.iter().map(|path| file(path, b"shared content")));
    let new = api
        .store()
        .publish_layer(&project, &files, commit("after bulk files"))
        .await;

    for (path, key) in [
        (
            format!("{UI}/Large/layer/snapshots/{}/tree?path=bulk", new.id),
            "entries",
        ),
        (
            format!("{UI}/Large/layer/diff?from={}&to={}", old.id, new.id),
            "changes",
        ),
    ] {
        let response = api.send_raw(request(Method::GET, &path, None, None)).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let bytes = to_bytes(response.into_body(), 4 << 20)
            .await
            .expect("bounded listing body");
        let body: Value = serde_json::from_slice(&bytes).expect("listing response JSON");
        assert_eq!(body["truncated"], true, "{path}");
        let rows = body[key].as_array().expect("result rows");
        assert_eq!(rows.len(), 10_000, "{path}");
        assert_eq!(rows[0]["path"], "bulk/file-00000");
        assert_eq!(rows[9_999]["path"], "bulk/file-09999");
    }
    api.close().await;
}
