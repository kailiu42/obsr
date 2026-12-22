#[path = "support/source.rs"]
pub mod support;

use std::fmt::Write as _;

use axum::{
    body::{Body, Bytes},
    http::{Method, Request, StatusCode, header, request::Builder},
};
use futures_util::stream;
use obsr_model::xml::{
    self, ProjectMeta,
    project::{ProjectChild, Repository, RepositoryChild},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, XML_BODY_LIMIT};

const PROJECTS: &str = "/ui-api/v1/projects";
const PROJECT: &str = "/ui-api/v1/projects/Core";
const PACKAGES: &str = "/ui-api/v1/projects/Core/packages";
const PACKAGE: &str = "/ui-api/v1/projects/Core/packages/app";
const COMMITS: &str = "/ui-api/v1/projects/Core/packages/app/commits";
const REPOS: &str = "/ui-api/v1/projects/Core/repositories";
const SESSION: &str = "/ui-api/v1/session";
const PROJECT_XML: &str = "/source/Core/_meta";
const MISSING_MD5: &str = "11111111111111111111111111111111";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = api
            .send(
                Request::get(SESSION)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("session request"),
            )
            .await;
        let session = success(&session, StatusCode::OK);
        let csrf = session["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    fn request(&self, method: Method, path: &str) -> Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
    }

    async fn upload(
        &self,
        api: &SourceApi,
        package: &str,
        name: &str,
        body: impl Into<Body>,
    ) -> Value {
        let request = self
            .request(Method::PUT, &format!("{package}/blobs/{name}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body.into())
            .expect("upload request");
        success(&api.send(request).await, StatusCode::OK)
    }

    fn commit(
        &self,
        package: &str,
        base_rev: u64,
        comment: &str,
        upsert: Value,
        delete: Value,
    ) -> Request<Body> {
        json_request(
            self.request(Method::POST, &format!("{package}/commits")),
            json!({"base_rev": base_rev, "comment": comment, "upsert": upsert, "delete": delete}),
        )
    }
}

fn json_request(request: Builder, payload: Value) -> Request<Body> {
    request
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .expect("JSON request")
}

async fn get(api: &SourceApi, path: &str, browser: Option<&Browser>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(browser) = browser {
        request = request.header(header::COOKIE, &browser.cookie);
    }
    api.send(request.body(Body::empty()).expect("GET request"))
        .await
}

fn success(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&response.body).expect("JSON response")
}

fn problem(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&response.body).expect("Problem response");
    assert_eq!(body["status"], status.as_u16());
    body
}

async fn xml_put(api: &SourceApi, path: &str, xml: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), xml)
        .await
        .assert_ok();
}

async fn seed_core(api: &SourceApi) -> Browser {
    let alice = Browser::login(api, ALICE).await;
    // Resolve Bob before assigning a role to his local account.
    api.call(Method::GET, "/source", Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);
    xml_put(
        api,
        PROJECT_XML,
        r#"<project><person userid="alice" role="maintainer"/><person userid="bob" role="reader"/></project>"#,
    )
    .await;
    xml_put(api, "/source/Core/app/_meta", "<package/>").await;
    alice
}

fn project_payload(name: &str, repositories: Value) -> Value {
    json!({
        "name": name, "title": "My project", "description": "A browser-created project",
        "url": "https://example.test/project", "repositories": repositories
    })
}

fn package_payload(name: &str) -> Value {
    json!({"name": name, "title": "Example app", "description": "Sources from the browser"})
}

fn assert_file(response: &TestResponse, md5: &Value, bytes: &[u8]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(response.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(response.headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(
        response.headers[header::ETAG].to_str().expect("file ETag"),
        md5.to_string()
    );
    assert_eq!(response.body.as_ref(), bytes);
}

#[tokio::test]
async fn creates_home_project_and_package_then_edits_and_downloads_versioned_sources() {
    const HOME: &str = "/ui-api/v1/projects/home:alice";
    const APP: &str = "/ui-api/v1/projects/home:alice/packages/hello";

    let api = SourceApi::start().await;
    let alice = Browser::login(&api, ALICE).await;
    xml_put(
        &api,
        "/source/Base/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    let repositories = json!([{
        "name": "standard", "archs":["x86_64"], "paths":[{"project":"Base","repository":"standard"}]
    }]);
    let project = project_payload("home:alice", repositories.clone());
    let created = success(
        &api.send(json_request(
            alice.request(Method::POST, PROJECTS),
            project.clone(),
        ))
        .await,
        StatusCode::CREATED,
    );
    for field in ["name", "title", "description", "url", "repositories"] {
        assert_eq!(created[field], project[field], "{field}");
    }
    assert_eq!(
        success(&get(&api, HOME, Some(&alice)).await, StatusCode::OK),
        created
    );

    let package = package_payload("hello");
    let create_package = || {
        json_request(
            alice.request(Method::POST, &format!("{HOME}/packages")),
            package.clone(),
        )
    };
    let created = success(&api.send(create_package()).await, StatusCode::CREATED);
    for field in ["name", "title", "description"] {
        assert_eq!(created[field], package[field], "{field}");
    }
    assert_eq!(created.get("current"), Some(&Value::Null));
    assert_eq!(
        success(&get(&api, APP, Some(&alice)).await, StatusCode::OK),
        created
    );
    assert_eq!(
        problem(&api.send(create_package()).await, StatusCode::CONFLICT)["code"],
        "package_exists"
    );
    assert_eq!(
        problem(
            &api.send(json_request(alice.request(Method::POST, PROJECTS), project))
                .await,
            StatusCode::CONFLICT
        )["code"],
        "project_exists"
    );

    let first = alice.upload(&api, APP, "hello.txt", "abc").await;
    assert_eq!(
        first,
        json!({
            "md5":"900150983cd24fb0d6963f7d28e17f72",
            "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "size":3
        })
    );
    let removed = alice.upload(&api, APP, "remove.me", "remove this").await;
    let history = format!("{APP}/revisions");
    assert_eq!(
        success(&get(&api, &history, Some(&alice)).await, StatusCode::OK)["items"],
        json!([])
    );

    let initial = alice.commit(
        APP,
        0,
        "initial source",
        json!([{"name":"hello.txt","md5":first["md5"]},{"name":"remove.me","md5":removed["md5"]}]),
        json!([]),
    );
    let initial = success(&api.send(initial).await, StatusCode::OK);
    let revisions = success(&get(&api, &history, Some(&alice)).await, StatusCode::OK);
    assert_eq!(revisions["items"], json!([initial["revision"]]));
    assert_eq!(initial["revision"]["rev"], 1);
    assert_eq!(initial["revision"]["comment"], "initial source");
    assert_eq!(initial["revision"]["user"], "alice");
    assert_eq!(initial["files"].as_array().expect("initial files").len(), 2);

    // A two-frame binary upload larger than the XML/JSON limit remains a blob.
    let binary = Bytes::from(vec![0xff; XML_BODY_LIMIT + 2]);
    let (prefix, suffix) = (binary.slice(..2), binary.slice(2..));
    let stream = Body::from_stream(stream::iter([Ok::<_, std::io::Error>(prefix), Ok(suffix)]));
    let uploaded = alice.upload(&api, APP, "hello.txt", stream).await;
    assert_eq!(uploaded["size"], binary.len());
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(&binary) {
        write!(digest, "{byte:02x}").expect("write digest");
    }
    assert_eq!(uploaded["sha256"], digest);
    assert_ne!(uploaded["md5"], first["md5"]);

    let edited = alice.commit(
        APP,
        1,
        "replace and delete",
        json!([{"name":"hello.txt","md5":uploaded["md5"]}]),
        json!(["remove.me"]),
    );
    let edited = success(&api.send(edited).await, StatusCode::OK);
    let files = edited["files"].as_array().expect("committed files");
    assert_eq!(edited["revision"]["rev"], 2);
    assert_eq!(edited["revision"]["user"], "alice");
    assert_eq!(edited["revision"]["comment"], "replace and delete");
    assert_eq!(
        files.len(),
        1,
        "only the explicitly retained file should be committed"
    );
    assert_eq!(files[0]["name"], "hello.txt");
    assert_eq!(files[0]["md5"], uploaded["md5"]);
    assert_eq!(files[0]["size"], binary.len());
    let listing = success(
        &get(&api, &format!("{APP}/files"), Some(&alice)).await,
        StatusCode::OK,
    );
    assert_eq!(listing["rev"], "2");
    assert_eq!(listing["files"], edited["files"]);
    assert_file(
        &get(&api, &format!("{APP}/files/hello.txt"), None).await,
        &uploaded["md5"],
        &binary,
    );
    assert_file(
        &get(&api, &format!("{APP}/files/hello.txt?rev=1"), None).await,
        &first["md5"],
        b"abc",
    );
    let removed_now = get(&api, &format!("{APP}/files/remove.me"), None).await;
    let removed_before = get(&api, &format!("{APP}/files/remove.me?rev=1"), None).await;
    problem(&removed_now, StatusCode::NOT_FOUND);
    assert_file(&removed_before, &removed["md5"], b"remove this");
    api.call(
        Method::PUT,
        "/source/home:alice/hello/staged.txt?rev=upload",
        Some(ALICE),
        "from osc",
    )
    .await
    .assert_status(StatusCode::OK);
    let pending = alice.upload(&api, APP, "pending", "from browser").await;
    let commit = |base| {
        alice.commit(
            APP,
            base,
            "browser change",
            json!([{"name":"pending","md5":pending["md5"]}]),
            json!([]),
        )
    };
    for (base, code) in [(1, "stale_revision"), (2, "upload_pending")] {
        let conflict = api.send(commit(base)).await;
        assert_eq!(problem(&conflict, StatusCode::CONFLICT)["code"], code);
    }
    let history = success(
        &get(&api, &format!("{APP}/revisions"), Some(&alice)).await,
        StatusCode::OK,
    );
    assert_eq!(
        history["items"],
        json!([edited["revision"], initial["revision"]])
    );
    let staged = success(
        &get(&api, &format!("{APP}/files?rev=upload"), Some(&alice)).await,
        StatusCode::OK,
    );
    let names: Vec<_> = staged["files"]
        .as_array()
        .expect("stage")
        .iter()
        .map(|file| file["name"].as_str().expect("filename"))
        .collect();
    assert_eq!(names, ["hello.txt", "staged.txt"]);
    let staged_file = get(
        &api,
        &format!("{APP}/files/staged.txt?rev=upload"),
        Some(&alice),
    )
    .await;
    staged_file.assert_status(StatusCode::OK);
    assert_eq!(staged_file.text(), "from osc");
    api.call(
        Method::POST,
        "/source/home:alice/hello?cmd=deleteuploadrev",
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::OK);
    let retried = success(&api.send(commit(2)).await, StatusCode::OK);
    assert_eq!(retried["revision"]["rev"], 3);
    assert_eq!(retried["revision"]["comment"], "browser change");
    assert_file(
        &get(&api, &format!("{APP}/files/pending"), Some(&alice)).await,
        &pending["md5"],
        b"from browser",
    );
    api.close().await;
}

#[tokio::test]
async fn concurrent_commits_from_two_sessions_keep_only_the_winning_tree() {
    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;
    let other = Browser::login(&api, ALICE).await;
    let a = alice.upload(&api, PACKAGE, "a", "left").await;
    let b = other.upload(&api, PACKAGE, "b", "right").await;
    let a = alice.commit(
        PACKAGE,
        0,
        "left",
        json!([{"name":"a","md5":a["md5"]}]),
        json!([]),
    );
    let b = other.commit(
        PACKAGE,
        0,
        "right",
        json!([{"name":"b","md5":b["md5"]}]),
        json!([]),
    );
    let (a, b) = tokio::join!(api.send(a), api.send(b));
    let (winner, loser, expected_file, expected_comment) = if a.status == StatusCode::OK {
        (&a, &b, "a", "left")
    } else {
        (&b, &a, "b", "right")
    };
    let winner = success(winner, StatusCode::OK);
    assert_eq!(winner["revision"]["rev"], 1);
    assert_eq!(winner["revision"]["comment"], expected_comment);
    assert_eq!(
        problem(loser, StatusCode::CONFLICT)["code"],
        "stale_revision"
    );

    let files = success(
        &get(&api, &format!("{PACKAGE}/files"), None).await,
        StatusCode::OK,
    );
    let files = files["files"].as_array().expect("committed files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], expected_file);
    let history = success(
        &get(&api, &format!("{PACKAGE}/revisions"), None).await,
        StatusCode::OK,
    );
    assert_eq!(history["items"], json!([winner["revision"]]));
    api.close().await;
}

#[tokio::test]
async fn writes_require_a_same_origin_session_csrf_and_modify_permission() {
    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;
    let bob = Browser::login(&api, BOB).await;
    let meta = get(&api, &format!("{PROJECT}/meta"), Some(&alice)).await;
    meta.assert_status(StatusCode::OK);
    let tag = meta.headers[header::ETAG].to_str().expect("metadata ETag");
    let cases = [
        (
            Method::POST,
            PROJECTS,
            project_payload("home:alice", json!([])),
        ),
        (Method::POST, PACKAGES, package_payload("another")),
        (Method::PUT, REPOS, json!({"repositories": []})),
        (
            Method::PUT,
            "/ui-api/v1/projects/Core/packages/app/blobs/foo",
            json!("data"),
        ),
        (
            Method::POST,
            COMMITS,
            json!({"base_rev":0,"upsert":[{"name":"foo","md5":MISSING_MD5}],"delete":[]}),
        ),
    ];

    for (method, path, payload) in &cases {
        let request = || {
            Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::IF_MATCH, tag)
        };
        let anonymous = api.send(json_request(request(), payload.clone())).await;
        assert_eq!(
            problem(&anonymous, StatusCode::UNAUTHORIZED)["code"],
            "authentication_required",
            "{path}"
        );
        for invalid in [
            request().header(header::COOKIE, &alice.cookie),
            request()
                .header(header::COOKIE, &alice.cookie)
                .header("x-csrf-token", &bob.csrf),
            request()
                .header(header::COOKIE, &alice.cookie)
                .header("x-csrf-token", &alice.csrf)
                .header(header::ORIGIN, "https://other.example.test"),
        ] {
            let denied = api.send(json_request(invalid, payload.clone())).await;
            assert_eq!(
                problem(&denied, StatusCode::FORBIDDEN)["code"],
                "csrf_failed",
                "{path}"
            );
        }

        let denied = api
            .send(json_request(
                bob.request(method.clone(), path)
                    .header(header::IF_MATCH, tag),
                payload.clone(),
            ))
            .await;
        let denied = problem(&denied, StatusCode::FORBIDDEN);
        assert_ne!(denied["code"], "csrf_failed", "{path}");
    }

    xml_put(
        &api,
        "/source/home:bob/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    let hidden = api
        .send(json_request(
            bob.request(Method::POST, PROJECTS),
            project_payload("home:bob", json!([])),
        ))
        .await;
    assert_eq!(
        problem(&hidden, StatusCode::FORBIDDEN)["code"],
        "create_project_no_permission"
    );

    api.call(
        Method::POST,
        "/source/Core?cmd=lock&comment=test",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    let meta = get(&api, &format!("{PROJECT}/meta"), Some(&alice)).await;
    meta.assert_status(StatusCode::OK);
    for (method, path, payload) in cases.into_iter().skip(1) {
        let denied = api
            .send(json_request(
                alice
                    .request(method, path)
                    .header(header::IF_MATCH, &meta.headers[header::ETAG]),
                payload,
            ))
            .await;
        problem(&denied, StatusCode::FORBIDDEN);
    }
    api.close().await;
}

#[tokio::test]
async fn invalid_source_edits_do_not_create_revisions() {
    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;
    let item = json!({"name":"missing.txt","md5":MISSING_MD5});
    let service = json!({"name":"_service","md5":MISSING_MD5});
    for (upsert, delete, expected) in [
        (json!([]), json!([]), "empty_commit"),
        (json!([]), json!(["missing.txt"]), "unknown_file"),
        (json!([item]), json!([]), "missing_file_content"),
        (json!([service]), json!([]), "missing_file_content"),
        (json!([item, item]), json!([]), "duplicate_file"),
        (
            json!([]),
            json!(["missing.txt", "missing.txt"]),
            "duplicate_file",
        ),
        (json!([item]), json!(["missing.txt"]), "duplicate_file"),
    ] {
        let missing = upsert[0]["name"].as_str().map(str::to_owned);
        let request = alice.commit(PACKAGE, 0, "invalid change", upsert, delete);
        let response = api.send(request).await;
        let body = problem(&response, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], expected, "{}", response.text());
        if expected == "missing_file_content" {
            assert!(
                body["detail"]
                    .as_str()
                    .expect("missing content detail")
                    .contains(missing.as_deref().expect("missing file name"))
            );
        }
    }

    // Short names let this request reach the entry cap before the JSON byte limit.
    let limited = alice.commit(PACKAGE, 0, "", json!([]), json!(vec!["a"; 1001]));
    let limited = api.send(limited).await;
    assert_eq!(
        problem(&limited, StatusCode::BAD_REQUEST)["code"],
        "too_many_files"
    );

    for (name, status, expected) in [
        ("_service:x", StatusCode::FORBIDDEN, "file_read_only"),
        ("_attribute", StatusCode::BAD_REQUEST, "unsupported"),
        ("_link", StatusCode::BAD_REQUEST, "validation_failed"),
        ("_service", StatusCode::BAD_REQUEST, "validation_failed"),
    ] {
        let request = alice
            .request(Method::PUT, &format!("{PACKAGE}/blobs/{name}"))
            .body(Body::from("<not-xml"))
            .expect("invalid upload");
        let response = api.send(request).await;
        assert_eq!(problem(&response, status)["code"], expected, "{name}");
    }
    let oversized = alice
        .request(Method::PUT, &format!("{PACKAGE}/blobs/_link"))
        .body(Body::from(vec![b' '; XML_BODY_LIMIT + 1]))
        .expect("oversized link");
    problem(&api.send(oversized).await, StatusCode::PAYLOAD_TOO_LARGE);
    let history = success(
        &get(&api, &format!("{PACKAGE}/revisions"), None).await,
        StatusCode::OK,
    );
    assert_eq!(history["items"], json!([]));
    api.close().await;
}

#[tokio::test]
async fn commits_and_downloads_invalid_constraints_as_opaque_bytes() {
    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;

    let invalid_xml = b"<constraints>\r\n\0\xff";
    let mut binary = vec![b' '; XML_BODY_LIMIT + 1];
    binary[..invalid_xml.len()].copy_from_slice(invalid_xml);
    let binary = Bytes::from(binary);
    let (prefix, suffix) = (
        binary.slice(..invalid_xml.len()),
        binary.slice(invalid_xml.len()..),
    );
    let stream = Body::from_stream(stream::iter([Ok::<_, std::io::Error>(prefix), Ok(suffix)]));
    let uploaded = alice.upload(&api, PACKAGE, "_constraints", stream).await;
    assert_eq!(uploaded["size"], binary.len());

    let request = alice.commit(
        PACKAGE,
        0,
        "add constraints",
        json!([{"name":"_constraints","md5":uploaded["md5"]}]),
        json!([]),
    );
    api.send(request).await.assert_status(StatusCode::OK);
    assert_file(
        &get(
            &api,
            &format!("{PACKAGE}/files/_constraints?rev=1"),
            Some(&alice),
        )
        .await,
        &uploaded["md5"],
        &binary,
    );
    api.close().await;
}

#[tokio::test]
async fn expands_links_for_reads_and_rechecks_target_access_before_reads_and_commits() {
    const PENDING: &str = "/ui-api/v1/projects/Core/packages/pending";

    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;
    xml_put(&api, "/source/Core/pending/_meta", "<package/>").await;
    xml_put(&api, "/source/Upstream/_meta", "<project/>").await;
    xml_put(&api, "/source/Upstream/app/_meta", "<package/>").await;
    api.call(Method::PUT, "/source/Upstream/app/foo", Some(ADMIN), "abc")
        .await
        .assert_status(StatusCode::OK);
    let link = r#"<link project="Upstream" package="app"/>"#;
    let blob = alice.upload(&api, PACKAGE, "_link", link).await;
    let pending = alice.upload(&api, PENDING, "_link", link).await;
    let committed = alice.commit(
        PACKAGE,
        0,
        "link",
        json!([{"name":"_link","md5":blob["md5"]}]),
        json!([]),
    );
    api.send(committed).await.assert_status(StatusCode::OK);
    let raw = get(&api, &format!("{PACKAGE}/files/_link?rev=1"), None).await;
    assert_file(&raw, &blob["md5"], link.as_bytes());
    let expanded_path = format!("{PACKAGE}/files/foo?expand=true");
    let expanded = get(&api, &expanded_path, Some(&alice)).await;
    assert_file(
        &expanded,
        &json!("900150983cd24fb0d6963f7d28e17f72"),
        b"abc",
    );

    xml_put(
        &api,
        "/source/Upstream/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    let expanded = get(&api, &expanded_path, Some(&alice)).await;
    let request = alice
        .request(Method::PUT, &format!("{PACKAGE}/blobs/_link"))
        .body(Body::from(link))
        .expect("link upload");
    let upload = api.send(request).await;
    let reuse = alice.commit(
        PENDING,
        0,
        "reuse link",
        json!([{"name":"_link","md5":pending["md5"]}]),
        json!([]),
    );
    let reuse = api.send(reuse).await;
    for reply in [&expanded, &upload] {
        assert_eq!(
            problem(reply, StatusCode::NOT_FOUND)["code"],
            "unknown_project"
        );
    }
    assert_eq!(
        problem(&reuse, StatusCode::FORBIDDEN)["code"],
        "source_access_no_permission"
    );
    let history = success(
        &get(&api, &format!("{PENDING}/revisions"), Some(&alice)).await,
        StatusCode::OK,
    );
    assert_eq!(history["items"], json!([]));
    api.close().await;
}

fn repository(meta: &ProjectMeta, name: &str) -> Repository {
    meta.children
        .iter()
        .find_map(|child| match child {
            ProjectChild::Repository(repo) if repo.name.as_str() == name => Some(repo.clone()),
            _ => None,
        })
        .expect("repository in project metadata")
}

#[tokio::test]
async fn repository_replacement_requires_current_etag_and_preserves_other_project_metadata() {
    let api = SourceApi::start().await;
    let alice = Browser::login(&api, ALICE).await;
    xml_put(
        &api,
        "/source/Base/_meta",
        r#"<project>
        <repository name="standard"><arch>x86_64</arch></repository>
        <repository name="backup"><arch>x86_64</arch></repository>
        <repository name="mirror"><arch>x86_64</arch></repository>
    </project>"#,
    )
    .await;
    xml_put(&api, PROJECT_XML, r#"<project>
        <title>Core sources</title><description>Do not change</description><url>https://example.test/core</url>
        <person userid="alice" role="maintainer"/>
        <publish><disable/></publish>
        <repository name="retired"><arch>x86_64</arch></repository>
        <repository name="standard" rebuild="direct" block="local" linkedbuild="all">
            <path project="Base" repository="standard"/>
            <hostsystem project="Base" repository="backup"/>
            <arch>x86_64</arch>
        </repository>
    </project>"#).await;

    let meta_path = format!("{PROJECT}/meta");
    let old_meta = get(&api, &meta_path, Some(&alice)).await;
    let old = success(&old_meta, StatusCode::OK);
    let old_tag = old_meta.headers[header::ETAG]
        .to_str()
        .expect("original ETag");
    let detail = success(&get(&api, PROJECT, Some(&alice)).await, StatusCode::OK);
    assert_eq!(detail["meta_etag"], old_tag);

    let repositories = json!([
        {"name":"added", "archs":["x86_64"], "paths":[]},
        {"name":"standard", "archs":["aarch64"], "paths":[{"project":"Base","repository":"mirror"}]}
    ]);
    let replace = |tag: Option<&str>, repositories: &Value| {
        let mut request = alice.request(Method::PUT, REPOS);
        if let Some(tag) = tag {
            request = request.header(header::IF_MATCH, tag);
        }
        json_request(request, json!({"repositories":repositories}))
    };
    let missing = api.send(replace(None, &repositories)).await;
    assert_eq!(
        problem(&missing, StatusCode::PRECONDITION_REQUIRED)["code"],
        "precondition_required"
    );

    let updated = api.send(replace(Some(old_tag), &repositories)).await;
    let updated = success(&updated, StatusCode::OK);
    let actual = updated["repositories"].as_array().expect("repositories");
    let expected = repositories.as_array().expect("requested repositories");
    assert_eq!(actual.len(), expected.len());
    for repo in expected {
        assert!(actual.contains(repo), "missing repository: {repo}");
    }
    assert_eq!(updated["permissions"], detail["permissions"]);
    let tag = updated["meta_etag"].as_str().expect("new metadata ETag");
    assert_ne!(tag, old_tag);
    let stale = api.send(replace(Some(old_tag), &json!([]))).await;
    assert_eq!(
        problem(&stale, StatusCode::PRECONDITION_FAILED)["code"],
        "precondition_failed"
    );

    let new_meta = get(&api, &meta_path, Some(&alice)).await;
    let new = success(&new_meta, StatusCode::OK);
    assert_eq!(new_meta.headers[header::ETAG], tag);
    let xml = api.call(Method::GET, PROJECT_XML, Some(ALICE), "").await;
    xml.assert_status(StatusCode::OK);
    assert_eq!(new["content"], xml.text());
    let mut before: ProjectMeta =
        xml::from_str_strict(old["content"].as_str().expect("original XML"))
            .expect("original project metadata");
    let mut after: ProjectMeta =
        xml::from_str_strict(xml.text()).expect("updated project metadata");
    let mut old_repo = repository(&before, "standard");
    assert!(
        old_repo
            .children
            .iter()
            .any(|child| matches!(child, RepositoryChild::HostSystem(_)))
    );
    let mut new_repo = repository(&after, "standard");
    for repo in [&mut old_repo, &mut new_repo] {
        repo.children
            .retain(|child| !matches!(child, RepositoryChild::Path(_) | RepositoryChild::Arch(_)));
    }
    assert_eq!(
        old_repo, new_repo,
        "same-name repository lost XML-only settings"
    );
    for meta in [&mut before, &mut after] {
        meta.children
            .retain(|child| !matches!(child, ProjectChild::Repository(_)));
    }
    assert_eq!(
        before, after,
        "repository replacement changed other project metadata"
    );
    api.close().await;
}

#[tokio::test]
async fn reports_maintainer_reader_anonymous_and_home_project_capabilities() {
    let api = SourceApi::start().await;
    let alice = seed_core(&api).await;
    let bob = Browser::login(&api, BOB).await;
    for (browser, writable, home) in [
        (Some(&alice), true, Some("home:alice")),
        (Some(&bob), false, Some("home:bob")),
        (None, false, None),
    ] {
        let project = success(&get(&api, PROJECT, browser).await, StatusCode::OK);
        let package = success(&get(&api, PACKAGE, browser).await, StatusCode::OK);
        let session = success(&get(&api, SESSION, browser).await, StatusCode::OK);
        assert_eq!(
            project["permissions"],
            json!({
                "edit_meta":writable,"edit_prjconf":writable,"create_package":writable,"create_subproject":writable,"rebuild":writable,"delete":writable
            })
        );
        assert_eq!(
            package["permissions"],
            json!({
                "edit_meta":writable,"source_access":true,"edit_sources":writable,"rebuild":writable,"delete":writable
            })
        );
        if let Some(home) = home {
            assert_eq!(session["user"]["home_project"], home);
        } else {
            assert_eq!(session.get("user"), Some(&Value::Null));
        }
    }
    api.call(Method::PUT, "/configuration", Some(ADMIN),
        "<configuration><allow_user_to_create_home_project>off</allow_user_to_create_home_project></configuration>")
        .await
        .assert_status(StatusCode::OK);
    for browser in [&alice, &bob] {
        let session = success(&get(&api, SESSION, Some(browser)).await, StatusCode::OK);
        assert_eq!(session["user"].get("home_project"), Some(&Value::Null));
    }
    api.close().await;
}
