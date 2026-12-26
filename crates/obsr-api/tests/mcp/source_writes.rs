use super::{Fixture, RW_AUDIENCE};
use axum::http::StatusCode;
use reqwest::Response;
use serde_json::{Value, json};

const PROJECT: &str = "home:alice:mcp";

async fn write(fixture: &Fixture, action: &str, args: Value) -> Response {
    let tool = if matches!(action, "run_source_services" | "merge_source_services") {
        "obsr_service_write"
    } else {
        "obsr_source_write"
    };
    fixture
        .tls
        .client(Some(fixture.tls.identity()))
        .post(format!(
            "{}/internal/mcp/v1/rw/write/{tool}/{action}",
            fixture.url,
        ))
        .bearer_auth(fixture.token(json!(RW_AUDIENCE)))
        .json(&args)
        .send()
        .await
        .expect("MCP source write")
}

#[tokio::test]
async fn copy_checks_absence_at_the_destination_not_the_origin() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:mcp/_meta", "<project/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/origin/_meta", "<package/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/origin/note", "origin\n")
        .await;

    let mut args = json!({
        "action": "copy",
        "project": PROJECT,
        "package": "destination",
        "oproject": PROJECT,
        "opackage": "origin",
        "if_match": "0",
    });
    let reply = write(&fixture, "copy", args.clone()).await;
    assert_eq!(reply.status(), StatusCode::PRECONDITION_FAILED);
    let body: Value = reply.json().await.expect("stale envelope");
    assert_eq!(body["data"]["code"], "stale_revision");
    assert_eq!(body["data"]["current_revision"], Value::Null);

    args["if_match"] = json!("\"0\"");
    assert_eq!(
        write(&fixture, "copy", args.clone()).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .get_source("/source/home:alice:mcp/destination/note")
            .await
            .as_ref(),
        b"origin\n"
    );
    let reply = write(&fixture, "copy", args).await;
    assert_eq!(reply.status(), StatusCode::PRECONDITION_FAILED);
    let body: Value = reply.json().await.expect("stale envelope");
    assert_eq!(body["data"]["current_revision"], 1);
}

#[tokio::test]
async fn checked_file_deletion_rejects_stale_revisions_and_preserves_pending_uploads() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:mcp/_meta", "<project/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/demo/_meta", "<package/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/demo/note", "committed\n")
        .await;
    let mut args = json!({
        "action": "delete_file",
        "project": PROJECT,
        "package": "demo",
        "file": "note",
        "if_match": "0",
    });
    let reply = write(&fixture, "delete_file", args.clone()).await;
    assert_eq!(reply.status(), StatusCode::PRECONDITION_FAILED);
    let body: Value = reply.json().await.expect("stale envelope");
    assert_eq!(body["data"]["current_revision"], 1);

    fixture
        .put_source(
            "/source/home:alice:mcp/demo/pending?rev=upload",
            "pending\n",
        )
        .await;
    args["if_match"] = json!("1");
    let reply = write(&fixture, "delete_file", args.clone()).await;
    assert_eq!(reply.status(), StatusCode::CONFLICT);
    let body: Value = reply.json().await.expect("conflict envelope");
    assert_eq!(body["data"]["code"], "upload_pending");
    assert_eq!(
        fixture
            .get_source("/source/home:alice:mcp/demo/pending?rev=upload")
            .await
            .as_ref(),
        b"pending\n"
    );

    assert_eq!(
        write(
            &fixture,
            "delete_upload_revision",
            json!({
                "action": "delete_upload_revision",
                "project": PROJECT,
                "package": "demo",
                "if_match": "1",
            }),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let reply = write(&fixture, "delete_file", args.clone()).await;
    assert_eq!(reply.status(), StatusCode::OK);
    let body: Value = reply.json().await.expect("deletion receipt");
    assert_eq!(body["data"]["revision"], 2);

    fixture
        .put_project_as_admin(
            "/source/home:alice:mcp/_meta",
            "<project><lock><enable/></lock></project>",
        )
        .await;
    args["if_match"] = json!("2");
    let reply = write(&fixture, "delete_file", args).await;
    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
    let body: Value = reply.json().await.expect("locked envelope");
    assert_eq!(body["data"]["code"], "locked");
}

#[tokio::test]
async fn service_run_is_accepted_and_merge_rejects_a_stale_mark_at_the_right_head() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:mcp/_meta", "<project/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/demo/_meta", "<package/>")
        .await;
    fixture
        .put_source(
            "/source/home:alice:mcp/demo/_service",
            r#"<services><service name="set_version"><param name="version">1</param></service></services>"#,
        )
        .await;
    let reply = write(
        &fixture,
        "run_source_services",
        json!({"action":"run_source_services", "project":PROJECT, "package":"demo"}),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::ACCEPTED);
    let reply = write(
        &fixture,
        "merge_source_services",
        json!({
            "action": "merge_source_services",
            "project": PROJECT,
            "package": "demo",
            "if_match": "2",
            "expected_mark": "00000000000000000000000000000000",
        }),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::PRECONDITION_FAILED);
    let body: Value = reply.json().await.expect("stale envelope");
    assert_eq!(body["data"]["current_revision"], 2);
}
