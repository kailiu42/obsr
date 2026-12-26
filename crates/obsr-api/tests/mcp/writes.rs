use super::*;
use base64::prelude::BASE64_STANDARD;

async fn write(
    fixture: &Fixture,
    client: &Client,
    tool: &str,
    action: &str,
    args: Value,
) -> Response {
    let reply = client
        .post(format!(
            "{}/internal/mcp/v1/rw/write/{tool}/{action}",
            fixture.url
        ))
        .bearer_auth(fixture.token(json!(RW_AUDIENCE)))
        .json(&args)
        .send()
        .await
        .expect("MCP write response");
    assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
    reply
}

#[tokio::test]
async fn readonly_rejects_every_write_before_dispatch_and_rw_rejects_ro_tokens() {
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let rw = fixture.token(json!(RW_AUDIENCE));
    for line in include_str!("../../../obsr-mcp/contracts/v1/writes.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let mut fields = line.split('\t');
        let tool = fields.next().expect("tool");
        let action = fields.next().expect("action");
        for token in [&ro, &rw] {
            let reply = client
                .post(format!(
                    "{}/internal/mcp/v1/ro/write/{tool}/{action}",
                    fixture.url
                ))
                .bearer_auth(token)
                .json(&json!({"action":action}))
                .send()
                .await
                .expect("readonly edge response");
            assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{tool}/{action}");
        }
    }
    let reply = client
        .post(format!(
            "{}/internal/mcp/v1/rw/write/obsr_project_write/create_project",
            fixture.url
        ))
        .bearer_auth(ro)
        .json(&json!({}))
        .send()
        .await
        .expect("rw edge response");
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn conditional_project_write_and_archive_confirmation_preserve_the_previewed_target() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let project = "McpWrites";
    let create = json!({"name":project,"title":"Initial","description":"","repositories":[]});
    let reply = write(
        &fixture,
        &client,
        "obsr_project_write",
        "create_project",
        json!({"body":create.to_string()}),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::CREATED);
    let receipt = reply.json::<Value>().await.expect("created project");
    let first = receipt["data"]["meta_etag"]
        .as_str()
        .expect("initial validator");

    let replacement =
        format!("<project name=\"{project}\"><title>Changed</title><description/></project>");
    let change = json!({"project":project,"body":replacement});
    let no_condition = write(
        &fixture,
        &client,
        "obsr_meta_write",
        "put_project_meta",
        change.clone(),
    )
    .await;
    assert_eq!(no_condition.status(), StatusCode::PRECONDITION_REQUIRED);
    let mut change = change;
    change["if_match"] = json!(first);
    let archive = json!({"project":project,"if_match":first});
    let before = write(
        &fixture,
        &client,
        "obsr_project_write",
        "delete_project",
        archive.clone(),
    )
    .await;
    assert_eq!(before.status(), StatusCode::OK);
    let before = before.json::<Value>().await.expect("archive preview");
    assert_eq!(before["data"]["outcome"], "confirmation_required");
    assert_eq!(
        before["data"]["confirmation"]["targets"][0]["package_count"],
        0
    );

    let (a, b) = tokio::join!(
        write(
            &fixture,
            &client,
            "obsr_meta_write",
            "put_project_meta",
            change.clone()
        ),
        write(
            &fixture,
            &client,
            "obsr_meta_write",
            "put_project_meta",
            change
        ),
    );
    let result = match (a.status(), b.status()) {
        (StatusCode::OK, StatusCode::PRECONDITION_FAILED) => a,
        (StatusCode::PRECONDITION_FAILED, StatusCode::OK) => b,
        (a, b) => panic!("condition results: {a}, {b}"),
    };
    let current = result.json::<Value>().await.expect("changed project")["revision"].clone();
    assert_ne!(current, first);
    let mut stale = archive;
    stale["confirmation_id"] = before["data"]["confirmation"]["id"].clone();
    let reply = write(
        &fixture,
        &client,
        "obsr_project_write",
        "delete_project",
        stale,
    )
    .await;
    assert_eq!(reply.status(), StatusCode::PRECONDITION_FAILED);
    let refreshed = reply.json::<Value>().await.expect("stale preview");
    assert_eq!(refreshed["data"]["code"], "confirmation_stale");
    let preview = &refreshed["data"]["confirmation"];
    assert_eq!(preview["version"]["etag"], current);
    let archive = json!({"project":project,"if_match":current,"confirmation_id":preview["id"]});
    let reply = write(
        &fixture,
        &client,
        "obsr_project_write",
        "delete_project",
        archive,
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(
        reply.json::<Value>().await.expect("archive receipt")["data"]["outcome"],
        "committed"
    );
    let read = fixture
        .read(
            &client,
            &format!("/internal/mcp/v1/rw/read/obsr_project_read/get_project?project={project}"),
            &fixture.token(json!(RW_AUDIENCE)),
        )
        .await;
    assert_eq!(read.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn project_source_build_and_cleanup_use_the_same_authorized_write_flow() {
    use obsr_model::events::{EventPayload, RepoRebuildV1};

    let fixture = Fixture::start_on(TestDb::start().await, true, None, |api, db| {
        let backend = Backend::connect(db.db().clone(), "unused").expect("build control backend");
        api.with_build_control(Arc::new(backend))
    })
    .await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let project = "McpLifecycle";
    let package = "demo";
    let project_write = |action, args| write(&fixture, &client, "obsr_project_write", action, args);
    let source_write = |action, args| write(&fixture, &client, "obsr_source_write", action, args);
    let create = json!({"name":project,"title":"Lifecycle","description":"","repositories":[{"name":"standard","archs":["x86_64"],"paths":[]}]});
    let reply = project_write("create_project", json!({"body":create.to_string()})).await;
    assert_eq!(reply.status(), StatusCode::CREATED);
    let project_tag = reply.json::<Value>().await.expect("project")["data"]["meta_etag"].clone();
    let create = json!({"name":package,"title":"Demo","description":""});
    let reply = project_write(
        "create_package",
        json!({"project":project,"body":create.to_string()}),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::CREATED);
    let reply = fixture.read(
        &client,
        "/internal/mcp/v1/rw/read/obsr_meta_read/get_package_meta?project=McpLifecycle&package=demo",
        &fixture.token(json!(RW_AUDIENCE)),
    ).await;
    assert_eq!(reply.status(), StatusCode::OK);
    let package_tag = reply.json::<Value>().await.expect("package metadata")["revision"].clone();
    assert!(package_tag.is_string());
    let content = b"lifecycle\n";
    let digest = super::uploads::digest(content);
    let send_upload = |upload| {
        source_write(
            "upload_source_blob",
            json!({"project":project,"package":package,"file":"note","upload":upload}),
        )
    };
    let start = send_upload(json!({"size":content.len(),"sha256":digest})).await;
    assert!(start.status().is_success());
    let started = start.json::<Value>().await.expect("upload session");
    let id = &started["data"]["upload_id"];
    assert!(id.is_string());
    let chunk = send_upload(
        json!({"id":id,"offset":0,"data":BASE64_STANDARD.encode(content),"chunk_sha256":digest}),
    )
    .await;
    assert!(chunk.status().is_success());
    let done = send_upload(json!({"id":id,"complete":true})).await;
    assert!(done.status().is_success());
    let done = done.json::<Value>().await.expect("upload receipt");
    let md5 = done["data"]["md5"].as_str().expect("uploaded blob md5");
    let edits = json!({"upsert":[{"name":"note","md5":md5}],"delete":[]});
    let reply = source_write(
        "commit_sources",
        json!({"project":project,"package":package,"if_match":"0","body":edits.to_string()}),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(
        fixture
            .get_source("/source/McpLifecycle/demo/note")
            .await
            .as_ref(),
        content
    );

    let mut rebuild =
        json!({"project":project,"package":[package],"repository":["standard"],"arch":["x86_64"]});
    let reply = write(
        &fixture,
        &client,
        "obsr_build_write",
        "rebuild",
        rebuild.clone(),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    rebuild["confirmation_id"] =
        reply.json::<Value>().await.expect("rebuild preview")["data"]["confirmation"]["id"].clone();
    let reply = write(&fixture, &client, "obsr_build_write", "rebuild", rebuild).await;
    assert_eq!(reply.status(), StatusCode::OK);
    let event = sqlx::query_scalar::<_, Value>("SELECT payload FROM events WHERE kind = $1")
        .bind(RepoRebuildV1::TYPE)
        .fetch_one(fixture.db.db().pool())
        .await
        .expect("rebuild event");
    assert_eq!(event["package"], package);

    for (action, mut args) in [
        (
            "delete_package",
            json!({"project":project,"package":package,"if_match":package_tag}),
        ),
        (
            "delete_empty_project",
            json!({"project":project,"if_match":project_tag}),
        ),
    ] {
        let reply = project_write(action, args.clone()).await;
        assert_eq!(reply.status(), StatusCode::OK);
        args["confirmation_id"] =
            reply.json::<Value>().await.expect("archive preview")["data"]["confirmation"]["id"]
                .clone();
        assert_eq!(project_write(action, args).await.status(), StatusCode::OK);
    }
}
