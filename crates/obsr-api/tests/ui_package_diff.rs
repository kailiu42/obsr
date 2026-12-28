#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, StatusCode, header},
};
use obsr_backend::testing::{TestLayerCommit, TestLayerFile};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, SourceApi};
use time::OffsetDateTime;

const UI: &str = "/ui-api/v1/projects";
const APP: &str = "Demo/app";
const EMPTY_TREE: &str = "d41d8cd98f00b204e9800998ecf8427e";
const PROTECTED: &str = "<sourceaccess><disable/></sourceaccess>";
const HIDDEN: &str = "<access><disable/></access>";

async fn put(api: &SourceApi, path: &str, body: impl Into<Body>) {
    api.call(Method::PUT, &format!("/source/{path}"), Some(ADMIN), body)
        .await
        .assert_status(StatusCode::OK);
}

async fn remove(api: &SourceApi, path: &str) {
    api.call(Method::DELETE, &format!("/source/{path}"), Some(ADMIN), "")
        .await
        .assert_ok();
}

async fn project(api: &SourceApi, name: &str, flags: &str) {
    put(
        api,
        &format!("{name}/_meta"),
        format!("<project>{flags}</project>"),
    )
    .await;
}

async fn app() -> SourceApi {
    let api = SourceApi::start().await;
    project(&api, "Demo", "").await;
    put(&api, "Demo/app/_meta", "<package/>").await;
    api
}

async fn get(api: &SourceApi, path: &str) -> Value {
    let response = api.call(Method::GET, path, None, "").await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&response.body).expect("UI JSON")
}

async fn diff(api: &SourceApi, resource: &str, query: &str) -> Value {
    get(api, &diff_path(resource, query)).await
}

fn package_path(resource: &str) -> String {
    let (project, package) = resource.split_once('/').expect("project/package fixture");
    format!("{UI}/{project}/packages/{package}")
}

fn diff_path(resource: &str, query: &str) -> String {
    format!("{}/{query}", package_path(resource))
}

async fn problem(
    api: &SourceApi,
    resource: &str,
    query: &str,
    status: StatusCode,
    code: &str,
) -> Value {
    let path = diff_path(resource, query);
    let response = api.call(Method::GET, &path, None, "").await;
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&response.body).expect("UI problem JSON");
    assert_eq!(body["status"], status.as_u16(), "{path}");
    assert_eq!(body["code"], code, "{path}: {body}");
    body
}

fn side(project: &str, package: &str, rev: &str, srcmd5: &Value) -> Value {
    json!({"project": project, "package": package, "rev": rev, "srcmd5": srcmd5})
}

fn file<'a>(diff: &'a Value, name: &str) -> &'a Value {
    diff["files"]
        .as_array()
        .expect("file array")
        .iter()
        .find(|entry| entry["newName"] == name || entry["oldName"] == name)
        .unwrap_or_else(|| panic!("missing file {name}: {diff}"))
}

#[tokio::test]
async fn compares_only_committed_revisions_and_defaults_to_the_selected_revisions_predecessor() {
    let api = app().await;
    put(&api, "Demo/app/note", "alpha\n").await;
    put(&api, "Demo/app/note", "beta <&>\n").await;
    put(&api, "Demo/app/note", "latest commit\n").await;
    put(&api, "Demo/app/note?rev=upload", "staged upload\n").await;

    let rev1 = get(&api, &diff_path(APP, "files?rev=1")).await;
    let rev2 = get(&api, &diff_path(APP, "files?rev=2")).await;
    let previous = diff(&api, APP, "diff?rev=2").await;
    assert_eq!(
        previous,
        json!({
            "old": side("Demo", "app", "1", &rev1["srcmd5"]),
            "new": side("Demo", "app", "2", &rev2["srcmd5"]),
            "files": [{
                "state": "changed", "oldName": "note", "newName": "note",
                "diff": "@@ -1,1 +1,1 @@\n-alpha\n+beta <&>\n", "binary": false,
                "lines": 3, "shown": 3, "truncated": false
            }]
        })
    );
    assert_eq!(diff(&api, APP, "diff?rev=2&orev=1").await, previous);

    let first = diff(&api, APP, "diff?rev=1").await;
    assert_eq!(first["old"], side("Demo", "app", "0", &json!(EMPTY_TREE)));
    assert_eq!(first["new"], previous["old"]);
    assert_eq!(first["files"][0]["state"], "added");
    assert_eq!(first["files"][0]["diff"], "@@ -0,0 +1,1 @@\n+alpha\n");
    assert_eq!(diff(&api, APP, "diff?rev=1&orev=0").await, first);
    let from_empty = diff(&api, APP, "diff?rev=2&orev=0").await;
    assert_eq!(from_empty["old"], first["old"]);
    assert_eq!(from_empty["new"], previous["new"]);
    assert_eq!(from_empty["files"][0]["state"], "added");
    assert_eq!(
        from_empty["files"][0]["diff"],
        "@@ -0,0 +1,1 @@\n+beta <&>\n"
    );

    let latest = diff(&api, APP, "diff?rev=3").await;
    assert_eq!(
        latest["files"][0]["diff"],
        "@@ -1,1 +1,1 @@\n-beta <&>\n+latest commit\n"
    );
    assert_eq!(
        diff(&api, APP, "diff?rev=2&orev=2").await,
        json!({"old": previous["new"], "new": previous["new"], "files": []})
    );
    api.close().await;
}

#[tokio::test]
async fn distinguishes_missing_file_sides_missing_diff_nodes_and_empty_diff_text() {
    let api = app().await;
    put(&api, "Demo/app/legacy", "unchanged rename content\n").await;
    put(&api, "Demo/app/deleted", "gone\n").await;
    remove(&api, "Demo/app/legacy").await;
    put(&api, "Demo/app/renamed", "unchanged rename content\n").await;
    remove(&api, "Demo/app/deleted").await;
    put(&api, "Demo/app/empty", "").await;
    put(&api, "Demo/app/added", "new\n").await;

    let result = diff(&api, APP, "diff?orev=2&rev=7").await;
    assert_eq!(result["files"].as_array().expect("file array").len(), 4);
    assert_eq!(
        file(&result, "renamed"),
        &json!({
            "state": "renamed", "oldName": "legacy", "newName": "renamed",
            "diff": null, "binary": false, "lines": null, "shown": null, "truncated": false
        })
    );
    assert_eq!(
        file(&result, "empty"),
        &json!({
            "state": "added", "oldName": null, "newName": "empty", "diff": "",
            "binary": false, "lines": 0, "shown": 0, "truncated": false
        })
    );
    assert_eq!(
        file(&result, "added"),
        &json!({
            "state": "added", "oldName": null, "newName": "added",
            "diff": "@@ -0,0 +1,1 @@\n+new\n",
            "binary": false, "lines": 2, "shown": 2, "truncated": false
        })
    );
    assert_eq!(
        file(&result, "deleted"),
        &json!({
            "state": "deleted", "oldName": "deleted", "newName": null,
            "diff": "@@ -1,1 +0,0 @@\n-gone\n",
            "binary": false, "lines": 2, "shown": 2, "truncated": false
        })
    );
    api.close().await;
}

// Each added member contributes 251 lines (one header and 250 insertions).
fn tar(members: usize) -> Vec<u8> {
    let contents = b"x\n".repeat(250);
    let mut tar = Vec::with_capacity((2 * members + 2) * 512);
    for index in 0..members {
        let mut header = [0_u8; 512];
        let name = format!("fixture/member-{index:03}.txt");
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(&contents);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

#[tokio::test]
async fn reports_binary_and_text_display_limits_without_ignoring_the_hard_budget() {
    let api = app().await;
    put(&api, "Demo/app/binary", &b"\0old"[..]).await;
    put(&api, "Demo/app/archive.tar", tar(1)).await;
    put(&api, "Demo/app/binary", &b"\0new"[..]).await;
    put(&api, "Demo/app/long", "line\n".repeat(250)).await;
    put(&api, "Demo/app/archive.tar", tar(82)).await;
    let result = diff(&api, APP, "diff?rev=5&orev=2").await;
    assert_eq!(
        file(&result, "binary"),
        &json!({
            "state": "changed", "oldName": "binary", "newName": "binary", "diff": "",
            "binary": true, "lines": 0, "shown": 0, "truncated": false
        })
    );
    let text = file(&result, "long");
    assert_eq!(text["lines"], 251);
    assert_eq!(text["shown"], 200);
    assert_eq!(text["truncated"], true);
    assert_eq!(
        text["diff"]
            .as_str()
            .expect("truncated text")
            .lines()
            .count(),
        200
    );
    assert_eq!(
        file(&result, "archive.tar"),
        &json!({
            "state": "changed", "oldName": "archive.tar", "newName": "archive.tar", "diff": "",
            "binary": false, "lines": 81 * 251, "shown": 0, "truncated": true
        })
    );

    put(&api, "Demo/app/budget", "before\n".repeat(4_001)).await;
    put(&api, "Demo/app/budget", "after\n".repeat(4_001)).await;
    problem(
        &api,
        APP,
        "diff?rev=7",
        StatusCode::PAYLOAD_TOO_LARGE,
        "diff_too_large",
    )
    .await;
    api.close().await;
}

#[tokio::test]
async fn linkdiff_derives_its_base_from_the_historical_link_and_rejects_unlinked_revisions() {
    let api = app().await;
    for package in ["base", "other"] {
        put(&api, &format!("Demo/{package}/_meta"), "<package/>").await;
        let file = format!("Demo/{package}/origin");
        put(&api, &file, format!("{package} first\n")).await;
        put(&api, &file, format!("{package} latest\n")).await;
    }
    put(&api, "Demo/app/_link", r#"<link package="base" rev="1"/>"#).await;
    put(&api, "Demo/app/local", "local addition\n").await;
    put(&api, "Demo/app/_link", r#"<link package="other" rev="1"/>"#).await;
    remove(&api, "Demo/app/_link").await;
    put(&api, "Demo/app/local?rev=upload", "staged upload\n").await;

    for (rev, base) in [("2", "base"), ("3", "other")] {
        let base_files = get(&api, &diff_path(&format!("Demo/{base}"), "files?rev=1")).await;
        let digest = base_files["srcmd5"].as_str().expect("target digest");
        let result = diff(&api, APP, &format!("linkdiff?rev={rev}")).await;
        assert_eq!(
            result["old"],
            side("Demo", base, digest, &base_files["srcmd5"])
        );
        let expanded = &result["new"]["srcmd5"];
        let expanded_digest = expanded.as_str().expect("expanded digest");
        assert_eq!(expanded_digest.len(), 32);
        assert_ne!(expanded, &base_files["srcmd5"]);
        assert_eq!(
            result["new"],
            side("Demo", "app", expanded_digest, expanded)
        );
        assert_eq!(result["files"].as_array().expect("file array").len(), 1);
        assert_eq!(file(&result, "local")["state"], "added");
        assert_eq!(
            file(&result, "local")["diff"],
            "@@ -0,0 +1,1 @@\n+local addition\n"
        );
    }
    for (resource, query) in [(APP, "linkdiff?rev=4"), ("Demo/base", "linkdiff?rev=1")] {
        problem(&api, resource, query, StatusCode::BAD_REQUEST, "not_link").await;
    }
    api.close().await;
}

#[tokio::test]
async fn diff_endpoints_recheck_source_access_and_visibility_at_each_link_hop() {
    let api = app().await;
    for (project_name, package) in [("Bridge", "middle"), ("Origin", "terminal")] {
        project(&api, project_name, "").await;
        put(
            &api,
            &format!("{project_name}/{package}/_meta"),
            "<package/>",
        )
        .await;
    }
    put(&api, "Origin/terminal/unpublished", "private payload\n").await;
    put(
        &api,
        "Bridge/middle/_link",
        r#"<link project="Origin" package="terminal" rev="1"/>"#,
    )
    .await;
    put(
        &api,
        "Demo/app/_link",
        r#"<link project="Bridge" package="middle" rev="1"/>"#,
    )
    .await;
    put(&api, "Demo/app/local", "local overlay\n").await;
    let visible = diff(&api, APP, "linkdiff?rev=2").await;
    assert_eq!(
        file(&visible, "local")["diff"],
        "@@ -0,0 +1,1 @@\n+local overlay\n"
    );

    put(
        &api,
        "Demo/app/_meta",
        format!("<package>{PROTECTED}</package>"),
    )
    .await;
    for query in ["diff?rev=2", "linkdiff?rev=2"] {
        problem(
            &api,
            APP,
            query,
            StatusCode::FORBIDDEN,
            "source_access_no_permission",
        )
        .await;
    }
    put(&api, "Demo/app/_meta", "<package/>").await;
    project(&api, "Demo", HIDDEN).await;
    for query in ["diff?rev=2", "linkdiff?rev=2"] {
        problem(&api, APP, query, StatusCode::NOT_FOUND, "unknown_project").await;
    }
    project(&api, "Demo", "").await;

    for (project_name, package) in [("Bridge", "middle"), ("Origin", "terminal")] {
        let meta = format!("{project_name}/{package}/_meta");
        put(&api, &meta, format!("<package>{PROTECTED}</package>")).await;
        let denied = problem(
            &api,
            APP,
            "linkdiff?rev=2",
            StatusCode::FORBIDDEN,
            "source_access_no_permission",
        )
        .await;
        assert_eq!(denied["title"], "No permission to access source");
        put(&api, &meta, "<package/>").await;

        project(&api, project_name, HIDDEN).await;
        let hidden = problem(
            &api,
            APP,
            "linkdiff?rev=2",
            StatusCode::NOT_FOUND,
            "unknown_project",
        )
        .await;
        assert_eq!(hidden["title"], "Source project not found");
        for response in [denied, hidden] {
            let body = response.to_string();
            for secret in [
                "Bridge",
                "middle",
                "Origin",
                "terminal",
                "unpublished",
                "private payload",
            ] {
                assert!(!body.contains(secret), "{body}");
            }
        }
        project(&api, project_name, "").await;
        assert_eq!(diff(&api, APP, "linkdiff?rev=2").await, visible);
    }
    api.close().await;
}

#[tokio::test]
async fn rejects_unavailable_revisions_and_parameters_outside_the_ui_contract() {
    let api = app().await;
    put(&api, "Demo/app/note", "real commit\n").await;
    for query in ["diff?rev=2", "diff?rev=1&orev=2", "linkdiff?rev=2"] {
        problem(
            &api,
            APP,
            query,
            StatusCode::NOT_FOUND,
            "revision_not_found",
        )
        .await;
    }
    for query in [
        "diff",
        "diff?orev=0",
        "diff?rev=",
        "diff?rev=0",
        "diff?rev=-1",
        "diff?rev=%2B1",
        "diff?rev=%201",
        "diff?rev=1e0",
        "diff?rev=upload",
        "diff?rev=latest",
        "diff?rev=0123456789abcdef0123456789abcdef",
        "diff?rev=9223372036854775808",
        "diff?rev=18446744073709551616",
        "diff?rev=1&rev=1",
        "diff?rev=1&r%65v=1",
        "diff?rev=1&orev=0&orev=0",
        "diff?rev=1&orev=-1",
        "diff?rev=1&orev=upload",
        "diff?rev=1&orev=18446744073709551616",
        "diff?rev=1&oproject=Demo&opackage=other",
        "diff?rev=1&opackage=other",
        "diff?rev=1&filelimit=0",
        "diff?rev=1&tarlimit=0",
        "diff?rev=1&limit=1",
        "diff?rev=1&expand=true",
        "diff?rev=1&unknown=1",
        "linkdiff",
        "linkdiff?rev=0",
        "linkdiff?rev=upload",
        "linkdiff?rev=1&rev=1",
        "linkdiff?rev=1&orev=0",
        "linkdiff?rev=1&linkrev=1",
        "linkdiff?rev=1&filelimit=0",
    ] {
        problem(
            &api,
            APP,
            query,
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        )
        .await;
    }
    api.close().await;
}

#[tokio::test]
async fn rejects_special_packages_and_layer_packages_on_both_endpoints() {
    let api = app().await;
    put(&api, "Demo/_patchinfo/_meta", "<package/>").await;
    let patchinfo = get(&api, &package_path("Demo/_patchinfo")).await;
    assert_eq!(patchinfo["name"], "_patchinfo");

    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    let maintainer = r#"<person userid="alice" role="maintainer"/>"#;
    project(&api, "RecipeLayer", maintainer).await;
    api.call(
        Method::POST,
        "/source/RecipeLayer/_yocto?cmd=setrole&role=layer",
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::OK);
    put(
        &api,
        "RecipeLayer/_meta",
        format!(
            r#"<project>{maintainer}<repository name="layer"/><scmsync>https://git.example.invalid/recipes.git?subdir=meta#main</scmsync></project>"#
        ),
    )
    .await;
    api.store()
        .publish_layer(
            &"RecipeLayer".parse().expect("layer project name"),
            &[
                TestLayerFile {
                    path: "meta/conf/layer.conf",
                    content: b"# layout\n",
                    executable: false,
                },
                TestLayerFile {
                    path: "meta/recipes/example_1.bb",
                    content: b"# recipe\n",
                    executable: false,
                },
            ],
            TestLayerCommit {
                author: "Browser Fixture <fixture@example.invalid>",
                authored_at: OffsetDateTime::UNIX_EPOCH,
                message: "recipe package",
            },
        )
        .await;
    let recipe = get(&api, &package_path("RecipeLayer/example")).await;
    assert_eq!(recipe["name"], "example");
    for query in ["diff?rev=1", "linkdiff?rev=1"] {
        for resource in ["Demo/_patchinfo", "RecipeLayer/example"] {
            problem(&api, resource, query, StatusCode::NOT_FOUND, "not_found").await;
        }
        let pseudo = diff_path("Demo/_project", query);
        api.call(Method::GET, &pseudo, None, "")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    api.close().await;
}
