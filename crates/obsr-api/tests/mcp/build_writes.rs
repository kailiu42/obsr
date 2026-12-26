use obsr_model::events::{EventPayload, RepoRebuildV1};

use super::*;

const PROJECT_META: &str =
    r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#;
const EXPANDED_META: &str = r#"<project><repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository></project>"#;
const MAINTAINED_PACKAGE: &str = r#"<package><person userid="alice" role="maintainer"/></package>"#;

#[tokio::test]
async fn confirmed_rebuild_rejects_changed_targets_and_rechecks_package_permission() {
    let fixture = Fixture::start_on(TestDb::start().await, true, None, |api, db| {
        let backend = Backend::connect(db.db().clone(), "unused").expect("build control backend");
        api.with_build_control(Arc::new(backend))
    })
    .await;
    fixture
        .put_project_as_admin("/source/Example/_meta", PROJECT_META)
        .await;
    fixture
        .put_project_as_admin("/source/Example/pkg/_meta", MAINTAINED_PACKAGE)
        .await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let token = fixture.token(json!(RW_AUDIENCE));
    let write = |args: Value| {
        client
            .post(format!(
                "{}/internal/mcp/v1/rw/write/obsr_build_write/rebuild",
                fixture.url
            ))
            .bearer_auth(&token)
            .json(&args)
            .send()
    };
    let args = json!({
        "action":"rebuild", "project":"Example", "repository":["standard"], "package":["pkg:debug"]
    });
    let response = write(args.clone()).await.expect("preview response");
    assert_eq!(response.status(), StatusCode::OK);
    let preview: Value = response.json().await.expect("preview envelope");
    assert_eq!(preview["data"]["outcome"], "confirmation_required");
    assert_eq!(
        preview["data"]["confirmation"]["targets"][0]["arch"],
        "x86_64"
    );
    assert_eq!(
        preview["data"]["confirmation"]["targets"][0]["items"][0]["package"],
        "pkg:debug"
    );
    let mut confirmed = args;
    confirmed["confirmation_id"] = preview["data"]["confirmation"]["id"].clone();

    fixture
        .put_project_as_admin("/source/Example/_meta", EXPANDED_META)
        .await;
    let response = write(confirmed.clone()).await.expect("stale response");
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let stale: Value = response.json().await.expect("stale envelope");
    assert_eq!(stale["data"]["code"], "confirmation_stale");
    let refreshed = &stale["data"]["confirmation"];
    assert_eq!(refreshed["targets"].as_array().expect("targets").len(), 2);
    confirmed["confirmation_id"] = refreshed["id"].clone();

    fixture
        .put_project_as_admin("/source/Example/pkg/_meta", "<package/>")
        .await;
    let response = write(confirmed.clone()).await.expect("permission response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let pool = fixture.db.db().pool();
    let events = || {
        sqlx::query_scalar::<_, Value>("SELECT payload FROM events WHERE kind = $1 ORDER BY id")
            .bind(RepoRebuildV1::TYPE)
            .fetch_all(pool)
    };
    assert!(events().await.expect("build outbox").is_empty());

    fixture
        .put_project_as_admin("/source/Example/pkg/_meta", MAINTAINED_PACKAGE)
        .await;
    let response = write(confirmed).await.expect("confirmed response");
    assert_eq!(response.status(), StatusCode::OK);
    let finished: Value = response.json().await.expect("receipt envelope");
    assert_eq!(
        finished["data"]["reports"],
        json!([[{"outcome":"applied"}],[{"outcome":"applied"}]])
    );
    let events = events().await.expect("build outbox");
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event["package"] == "pkg:debug" && event["repository"] == "standard")
    );
    for arch in ["aarch64", "x86_64"] {
        assert!(events.iter().any(|event| event["arch"] == arch));
    }

    let restart = |args: &Value| {
        client
            .post(format!(
                "{}/internal/mcp/v1/rw/write/obsr_build_write/restart",
                fixture.url
            ))
            .bearer_auth(&token)
            .json(args)
            .send()
    };
    let mut args = json!({"project":"Example","package":["pkg:debug"]});
    let reply = restart(&args).await.expect("restart preview");
    assert_eq!(reply.status(), StatusCode::OK);
    args["confirmation_id"] =
        reply.json::<Value>().await.expect("restart confirmation")["data"]["confirmation"]["id"]
            .clone();
    let reply = restart(&args).await.expect("restart receipt");
    assert_eq!(reply.status(), StatusCode::OK);
    let receipt = reply.json::<Value>().await.expect("restart data");
    assert!(
        receipt["data"]["follow_up"]
            .as_str()
            .expect("job lookup guidance")
            .contains("obsr_build_read")
    );
}
