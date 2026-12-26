#[path = "../support/signing.rs"]
#[allow(
    dead_code,
    reason = "shared signing fixture; scenarios use different helpers"
)]
mod signing;

use obsr_backend::{KeyOwner, ProjectKey, PublicKeyInfo};
use signing::{Call, FakeProjectKeys};

use super::*;

const ARMOR: &str = "fixture-public-key";
const EXPIRY: u64 = 2_000_000_000;

fn key(owner: &str, fingerprint: &str, expiry: u64) -> ProjectKey {
    ProjectKey {
        owner: KeyOwner::Project(owner.parse().expect("key owner")),
        armored: ARMOR.to_owned(),
        info: PublicKeyInfo {
            algo: "RSA".to_owned(),
            keysize: 2048,
            keyid: fingerprint.to_owned(),
            fingerprint: fingerprint.to_owned(),
            userid: owner.to_owned(),
            expires: Some(expiry),
        },
    }
}

async fn fixture() -> (Fixture, Arc<FakeProjectKeys>, Client) {
    let keys = Arc::new(FakeProjectKeys::new(key("Keys", "BB22", EXPIRY)));
    let fixture = Fixture::start_on(TestDb::start().await, true, None, |api, _| {
        api.with_signing_keys(keys.clone())
    })
    .await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    (fixture, keys, client)
}

async fn write(fixture: &Fixture, client: &Client, action: &str, args: Value) -> Response {
    client
        .post(format!(
            "{}/internal/mcp/v1/rw/write/obsr_key_write/{action}",
            fixture.url
        ))
        .bearer_auth(fixture.token(json!(RW_AUDIENCE)))
        .json(&args)
        .send()
        .await
        .expect("key write response")
}

async fn data(reply: Response, status: StatusCode) -> Value {
    assert_eq!(reply.status(), status);
    reply.json::<Value>().await.expect("key write envelope")["data"].take()
}

#[tokio::test]
async fn key_confirmation_is_stale_after_xml_rotation_and_single_use_after_refresh() {
    let (fixture, keys, client) = fixture().await;
    fixture
        .put_project_as_admin(
            "/source/Keys/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    fixture
        .put_project_as_admin("/source/Keys:Child/_meta", "<project/>")
        .await;
    keys.insert(key("Keys:Child", "AA11", EXPIRY));

    let action = "delete_project_key";
    let mut args = json!({"project":"Keys:Child"});
    let preview = data(
        write(&fixture, &client, action, args.clone()).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["outcome"], "confirmation_required");
    let confirmation = &preview["confirmation"];
    assert_eq!(confirmation["targets"], json!([{"project":"Keys:Child"}]));
    assert_eq!(confirmation["version"]["fingerprint"], "aa11");
    assert_eq!(confirmation["version"]["expires_at"], EXPIRY);
    assert_eq!(confirmation["version"]["source_project"], "Keys:Child");
    assert_eq!(
        confirmation["effect"],
        "Retire the project's own signing key"
    );
    assert!(!preview.to_string().contains(ARMOR));

    let rotated = fixture
        .public_source(Method::POST, "/source/Keys:Child?cmd=createkey", "")
        .await;
    assert_eq!(rotated.status(), StatusCode::OK);

    args["confirmation_id"] = confirmation["id"].clone();
    let stale = data(
        write(&fixture, &client, action, args.clone()).await,
        StatusCode::PRECONDITION_FAILED,
    )
    .await;
    assert_eq!(stale["code"], "confirmation_stale");
    assert_eq!(stale["confirmation"]["version"]["fingerprint"], "bb22");

    args["confirmation_id"] = stale["confirmation"]["id"].clone();
    let (first, second) = tokio::join!(
        write(&fixture, &client, action, args.clone()),
        write(&fixture, &client, action, args),
    );
    let (committed, replay) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(
        data(committed, StatusCode::OK).await["outcome"],
        "committed"
    );
    assert_eq!(
        data(replay, StatusCode::CONFLICT).await["code"],
        "confirmation_invalid"
    );
    let writes: Vec<_> = keys
        .take_calls()
        .into_iter()
        .filter(|call| !matches!(call, Call::Lookup(_)))
        .collect();
    let child: obsr_model::types::ProjectName = "Keys:Child".parse().expect("child project");
    assert_eq!(
        writes,
        [Call::CreateKey(child.clone(), None), Call::DeleteKey(child)]
    );
}

#[tokio::test]
async fn key_confirmation_rechecks_inherited_expiration_after_waiting_for_the_lock() {
    let (fixture, keys, client) = fixture().await;
    fixture
        .put_project_as_admin(
            "/source/Keys/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    fixture
        .put_project_as_admin("/source/Keys:Child/_meta", "<project/>")
        .await;
    keys.insert(key("Keys", "AA11", EXPIRY));
    let mut args = json!({"project":"Keys:Child"});
    let preview = data(
        write(&fixture, &client, "create_key", args.clone()).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["confirmation"]["version"]["source_project"], "Keys");
    assert_eq!(preview["confirmation"]["version"]["fingerprint"], "aa11");
    assert_eq!(preview["confirmation"]["version"]["expires_at"], EXPIRY);

    // Hold the ancestor lock to simulate a writer changing the effective key while the
    // confirmation is in flight. Its fingerprint stays the same across an extension.
    let pool = fixture.db.db().pool();
    let mut gate = pool.begin().await.expect("begin ancestor metadata gate");
    obsr_db::advisory::xact_lock(&mut gate, "source-meta", "Keys")
        .await
        .expect("hold ancestor metadata lock");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("get gate backend PID");
    args["confirmation_id"] = preview["confirmation"]["id"].clone();
    let mut pending = std::pin::pin!(write(&fixture, &client, "create_key", args.clone()));
    let blocked = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
                 AND NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(blocker)
            .fetch_one(pool)
            .await
            .expect("inspect ancestor metadata lock waiters");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    tokio::select! {
        result = blocked => result.expect("key confirmation reached the ancestor lock"),
        reply = &mut pending => panic!("confirmed without waiting for the ancestor lock: {reply:?}"),
    }
    keys.insert(key("Keys", "AA11", EXPIRY + 7200));
    gate.commit().await.expect("release ancestor metadata lock");
    let stale = data(pending.await, StatusCode::PRECONDITION_FAILED).await;
    assert_eq!(stale["code"], "confirmation_stale");
    assert_eq!(
        stale["confirmation"]["version"]["expires_at"],
        EXPIRY + 7200
    );
    args["confirmation_id"] = stale["confirmation"]["id"].clone();
    assert_eq!(
        data(
            write(&fixture, &client, "create_key", args).await,
            StatusCode::OK
        )
        .await["outcome"],
        "committed"
    );

    let mut args = json!({"project":"Keys:Child","body":r#"{"action":"extend","days":7}"#});
    let action = "change_project_key";
    let preview = data(
        write(&fixture, &client, action, args.clone()).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["outcome"], "confirmation_required");
    assert_eq!(
        preview["confirmation"]["version"]["source_project"],
        "Keys:Child"
    );
    let child = "Keys:Child".parse().expect("child project");
    assert_eq!(
        keys.take_calls()
            .into_iter()
            .filter(|call| !matches!(call, Call::Lookup(_)))
            .collect::<Vec<_>>(),
        [Call::CreateKey(child, None)]
    );
    args["confirmation_id"] = preview["confirmation"]["id"].clone();
    assert_eq!(
        data(write(&fixture, &client, action, args).await, StatusCode::OK).await["outcome"],
        "committed"
    );
    assert_eq!(
        keys.take_calls()
            .into_iter()
            .filter(|call| !matches!(call, Call::Lookup(_)))
            .collect::<Vec<_>>(),
        [Call::ExtendKey(
            "Keys:Child".parse().expect("child project"),
            Some(7)
        )]
    );
}

#[tokio::test]
async fn key_actions_preserve_project_and_ancestor_permissions() {
    let (fixture, keys, client) = fixture().await;
    fixture
        .put_project_as_admin("/source/Keys/_meta", "<project/>")
        .await;
    fixture
        .put_project_as_admin(
            "/source/Keys:Child/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    keys.insert(key("Keys", "AA11", EXPIRY));
    keys.insert(key("Keys:Child", "BB22", EXPIRY));
    let actions = [
        ("create_key", json!({})),
        ("extend_key", json!({"days":"3"})),
        (
            "change_project_key",
            json!({"body":r#"{"action":"create"}"#}),
        ),
        ("delete_pubkey", json!({})),
        ("delete_project_key", json!({})),
    ];
    for (action, extras) in &actions {
        let mut args = extras.clone();
        args["project"] = json!("Keys");
        assert_eq!(
            write(&fixture, &client, action, args).await.status(),
            StatusCode::FORBIDDEN,
            "{action} as an unrelated user"
        );

        let mut args = extras.clone();
        args["project"] = json!("Keys:Child");
        let reply = write(&fixture, &client, action, args).await;
        if action.starts_with("delete") {
            assert_eq!(
                reply.status(),
                StatusCode::FORBIDDEN,
                "{action} as the target maintainer"
            );
        } else {
            let expected = if *action == "extend_key" {
                "committed"
            } else {
                "confirmation_required"
            };
            assert_eq!(data(reply, StatusCode::OK).await["outcome"], expected);
        }
    }

    fixture.set_roles(&[GlobalRole::Admin]).await;
    for (action, mut args) in actions {
        args["project"] = json!("Keys");
        let reply = write(&fixture, &client, action, args).await;
        let expected = if action == "extend_key" {
            "committed"
        } else {
            "confirmation_required"
        };
        let result = data(reply, StatusCode::OK).await;
        assert_eq!(result["outcome"], expected, "{action} as admin");
        if action == "delete_pubkey" {
            let args = json!({"project":"Keys","confirmation_id":result["confirmation"]["id"]});
            fixture.set_roles(&[]).await;
            assert_eq!(
                write(&fixture, &client, action, args).await.status(),
                StatusCode::FORBIDDEN,
                "confirmation cannot outlive delete permission"
            );
            fixture.set_roles(&[GlobalRole::Admin]).await;
        }
    }
}
