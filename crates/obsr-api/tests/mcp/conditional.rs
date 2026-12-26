use obsr_model::types::GlobalRole;
use reqwest::{Client, Response, StatusCode};
use serde_json::{Value, json};

use super::{Fixture, RO_AUDIENCE, RW_AUDIENCE, writes::assert_stale_revision};

async fn write(
    fixture: &Fixture,
    client: &Client,
    token: &str,
    tool: &str,
    action: &str,
    args: Value,
) -> StatusCode {
    let response = write_request(fixture, client, token, tool, action, args).await;
    let status = response.status();
    assert!(
        status.is_success() || status == StatusCode::PRECONDITION_FAILED,
        "{action}: {status} {}",
        response.text().await.expect("write result")
    );
    status
}

async fn write_request(
    fixture: &Fixture,
    client: &Client,
    token: &str,
    tool: &str,
    action: &str,
    mut args: Value,
) -> Response {
    args["action"] = json!(action);
    client
        .post(format!(
            "{}/internal/mcp/v1/rw/write/{tool}/{action}",
            fixture.url
        ))
        .bearer_auth(token)
        .json(&args)
        .send()
        .await
        .expect("internal write response")
}

async fn read(fixture: &Fixture, client: &Client, token: &str, path: &str) -> Value {
    let response = fixture
        .read(client, &format!("/internal/mcp/v1/ro/read/{path}"), token)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.expect("read result")
}

#[tokio::test]
async fn concurrent_attribute_replacements_do_not_both_use_the_same_revision() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:conditional/_meta", "<project/>")
        .await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let mutate = |action, args| write(&fixture, &client, &rw, "obsr_meta_write", action, args);
    assert_eq!(
        mutate(
            "put_namespace",
            json!({"namespace": "Race", "if_match": "\"0\"", "body": "<namespace name=\"Race\"/>"}),
        )
        .await,
        StatusCode::OK
    );
    let definition = json!({
        "namespace": "Race", "name": "Value", "if_match": "\"0\"",
        "body": "<definition namespace=\"Race\" name=\"Value\"/>",
    });
    let put_definition = |args| {
        write_request(
            &fixture,
            &client,
            &rw,
            "obsr_meta_write",
            "put_definition",
            args,
        )
    };
    let mut wrong = definition.clone();
    wrong["if_match"] = json!("\"wrong\"");
    assert_stale_revision(put_definition(wrong).await, "precondition_failed", "\"0\"").await;
    assert_eq!(
        put_definition(definition.clone()).await.status(),
        StatusCode::OK,
    );
    let definition_read = read(
        &fixture,
        &client,
        &ro,
        "obsr_meta_read/show_definition?namespace=Race&name=Value",
    )
    .await;
    assert_stale_revision(
        put_definition(definition).await,
        "precondition_failed",
        definition_read["revision"]
            .as_str()
            .expect("definition revision"),
    )
    .await;

    let path = "obsr_meta_read/show_project_attributes?project=home:alice:conditional";
    let initial = read(&fixture, &client, &ro, path).await;
    let revision = initial["revision"].as_str().expect("attribute revision");
    let replace = |value| {
        write_request(
            &fixture,
            &client,
            &rw,
            "obsr_meta_write",
            "replace_project_attributes",
            json!({
                "project": "home:alice:conditional", "if_match": revision,
                "body": format!("<attributes><attribute namespace=\"Race\" name=\"Value\"><value>{value}</value></attribute></attributes>"),
            }),
        )
    };
    let (first, second) = tokio::join!(replace("first"), replace("second"));
    let (winner, stale) = match (first.status(), second.status()) {
        (StatusCode::OK, StatusCode::PRECONDITION_FAILED) => ("first", second),
        (StatusCode::PRECONDITION_FAILED, StatusCode::OK) => ("second", first),
        statuses => panic!("expected one writer and one stale request, got {statuses:?}"),
    };
    let final_value = read(&fixture, &client, &ro, path).await;
    assert_stale_revision(
        stale,
        "precondition_failed",
        final_value["revision"]
            .as_str()
            .expect("attribute revision"),
    )
    .await;
    assert!(
        final_value["data"]["text"]
            .as_str()
            .expect("attribute XML")
            .contains(&format!("<value>{winner}</value>"))
    );

    assert_eq!(
        mutate(
            "delete_definition",
            json!({"namespace": "Race", "name": "Value", "if_match": definition_read["revision"]}),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        mutate(
            "replace_project_attributes",
            json!({
                "project": "home:alice:conditional", "if_match": final_value["revision"],
                "body": "<attributes><attribute namespace=\"Race\" name=\"Value\"/></attributes>",
            }),
        )
        .await,
        StatusCode::PRECONDITION_FAILED,
        "catalog deletion invalidates the validator for the instance it drops",
    );
}

#[tokio::test]
async fn capability_updates_match_the_requested_label_not_the_registry() {
    let fixture = Fixture::start().await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let mutate = |action, name, condition| {
        write(
            &fixture,
            &client,
            &rw,
            "obsr_resource_write",
            action,
            json!({"name": name, "if_match": condition}),
        )
    };
    assert_eq!(
        mutate("put_resource_capability", "mcp-label", "\"0\"").await,
        StatusCode::OK
    );
    let options = read(
        &fixture,
        &client,
        &ro,
        "obsr_resource_read/get_resource_options",
    )
    .await;
    let version = options["data"]["capability_versions"]["mcp-label"]
        .as_str()
        .expect("capability validator");
    assert_eq!(
        mutate("put_resource_capability", "mcp-other-label", "\"0\"").await,
        StatusCode::OK
    );
    assert_eq!(
        mutate("delete_resource_capability", "mcp-label", version).await,
        StatusCode::OK
    );
    assert_eq!(
        mutate("delete_resource_capability", "mcp-label", version).await,
        StatusCode::PRECONDITION_FAILED
    );
}

#[tokio::test]
async fn yocto_domain_and_role_validators_track_only_editable_state() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:yocto/_meta", "<project/>")
        .await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let mutate = |action, args| write(&fixture, &client, &rw, "obsr_yocto_write", action, args);
    let role_path = "obsr_yocto_read/get_yocto_role?project=home:alice:yocto";
    let absent = read(&fixture, &client, &ro, role_path).await;
    assert_eq!(
        mutate(
            "set_role",
            json!({"project": "home:alice:yocto", "role": "composition", "if_match": absent["revision"]}),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        mutate(
            "create_yocto_domain",
            json!({"body": "{\"name\":\"mcp-trust\",\"quota_bytes\":1200}"}),
        )
        .await,
        StatusCode::CREATED,
    );
    let registry = read(&fixture, &client, &ro, "obsr_yocto_read/list_yocto_domains").await;
    let domain = registry["data"]
        .as_array()
        .expect("domain listing")
        .iter()
        .find(|entry| entry["name"] == "mcp-trust")
        .expect("registered domain");
    let role = read(&fixture, &client, &ro, role_path).await;
    let assign = |body| {
        mutate(
            "put_yocto_project_domain",
            json!({"project": "home:alice:yocto", "if_match": role["revision"], "body": body}),
        )
    };
    assert_eq!(assign("{\"domain\":\"mcp-trust\"}").await, StatusCode::OK);
    assert_eq!(
        assign("{\"domain\":null}").await,
        StatusCode::PRECONDITION_FAILED
    );
    let update = |body| {
        mutate(
            "update_yocto_domain",
            json!({"name": "mcp-trust", "if_match": domain["version"], "body": body}),
        )
    };
    // The assignment changed the domain's project counts, but not its editable settings.
    assert_eq!(update("{\"quota_bytes\":2400}").await, StatusCode::OK);
    assert_eq!(
        update("{\"quota_bytes\":3600}").await,
        StatusCode::PRECONDITION_FAILED
    );
}
