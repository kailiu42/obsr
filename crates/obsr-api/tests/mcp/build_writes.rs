use obsr_model::events::{EventPayload, RepoRebuildV1};
use uuid::Uuid;

use super::*;

const PROJECT_META: &str =
    r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#;
const EXPANDED_META: &str = r#"<project><repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository></project>"#;
const MAINTAINED_PACKAGE: &str = r#"<package><person userid="alice" role="maintainer"/></package>"#;

#[tokio::test]
async fn confirmations_classify_a_target_removed_after_preview() {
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
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let token = fixture.token(json!(RW_AUDIENCE));
    let call = |tool, action, args: Value| {
        client
            .post(format!(
                "{}/internal/mcp/v1/rw/write/{tool}/{action}",
                fixture.url
            ))
            .bearer_auth(&token)
            .json(&args)
            .send()
    };
    let metadata = fixture
        .read(
            &client,
            "/internal/mcp/v1/rw/read/obsr_meta_read/get_project_meta?project=Example",
            &token,
        )
        .await;
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata: Value = metadata.json().await.expect("metadata envelope");
    let mut cases = [
        (
            "obsr_build_write",
            "rebuild",
            json!({"action":"rebuild","project":"Example","package":["pkg"]}),
        ),
        (
            "obsr_project_write",
            "delete_project",
            json!({"project":"Example","if_match":metadata["revision"]}),
        ),
    ];
    for (tool, action, args) in &mut cases {
        let response = call(*tool, *action, args.clone()).await.expect("preview");
        assert_eq!(response.status(), StatusCode::OK);
        let preview: Value = response.json().await.expect("preview envelope");
        args["confirmation_id"] = preview["data"]["confirmation"]["id"].clone();
    }

    let mut admin = fixture.claims(json!(PUBLIC_AUDIENCE));
    admin["sub"] = json!("admin-subject");
    admin["preferred_username"] = json!("admin");
    admin["groups"] = json!(["site-admins"]);
    let deleted = fixture
        .public_source_as(
            Method::DELETE,
            "/source/Example",
            "",
            &sign(&fixture.key, &admin),
        )
        .await;
    assert_eq!(deleted.status(), StatusCode::OK);

    for (tool, action, args) in cases {
        let mut initial = args.clone();
        initial
            .as_object_mut()
            .expect("call arguments")
            .remove("confirmation_id");
        let missing = call(tool, action, initial)
            .await
            .expect("initial missing target");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing.json::<Value>().await.expect("missing envelope")["data"]["code"],
            "unknown_project"
        );
        for _ in 0..2 {
            let stale = call(tool, action, args.clone())
                .await
                .expect("stale confirmation");
            assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                stale.json::<Value>().await.expect("stale envelope")["data"]["code"],
                "confirmation_stale",
                "a stale-target lookup must not consume the confirmation"
            );
        }

        let id: Uuid = args["confirmation_id"]
            .as_str()
            .expect("confirmation ID")
            .parse()
            .expect("confirmation UUID");
        let pool = fixture.db.db().pool();
        let foreign_id: Uuid = sqlx::query_scalar(
            "INSERT INTO mcp_confirmations (subject_id, tool, action, digest, created_at, expires_at)
             SELECT users.id, c.tool, c.action, c.digest, c.created_at, c.expires_at
             FROM mcp_confirmations c CROSS JOIN users WHERE c.id = $1 AND users.login = 'builder'
             RETURNING mcp_confirmations.id",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("confirmation belonging to the other seeded identity");
        sqlx::query(
            "UPDATE mcp_confirmations
             SET created_at = now() - interval '2 seconds', expires_at = now() - interval '1 second'
             WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("expire confirmation");
        let mut missing_id = args.clone();
        missing_id["confirmation_id"] = json!(Uuid::new_v4().to_string());
        let mut foreign = args.clone();
        foreign["confirmation_id"] = json!(foreign_id.to_string());
        for invalid in [args, missing_id, foreign] {
            let reply = call(tool, action, invalid)
                .await
                .expect("invalid confirmation");
            assert_eq!(reply.status(), StatusCode::CONFLICT);
            assert_eq!(
                reply.json::<Value>().await.expect("invalid envelope")["data"]["code"],
                "confirmation_invalid"
            );
        }
    }
}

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
