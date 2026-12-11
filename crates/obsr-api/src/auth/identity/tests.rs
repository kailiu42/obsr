use axum::response::IntoResponse;
use obsr_db::auth::users::Suspension;
use obsr_db::testing::TestDb;
use obsr_oidc::TokenSource;
use serde_json::json;

use super::*;

const ISSUER: &str = "https://idp.example.test";

fn oidc_config() -> ApiOidcConfig {
    serde_json::from_value(json!({
        "issuer": ISSUER,
        "audiences": ["obsr-api"],
        "clock_skew": "0s",
        "jwks_cache_ttl": "60s",
        "claims": {"login": "account", "groups": "teams"},
        "global_roles": {"admin": ["/ops/admins"], "moderator": ["Release"], "staff": ["QA"]},
        "client_logins": {"builder": "robot"}
    }))
    .expect("valid OIDC configuration")
}

fn verified(subject: &str, client_id: Option<&str>, claims: Value) -> VerifiedToken {
    VerifiedToken {
        issuer: ISSUER.into(),
        subject: subject.into(),
        audiences: vec!["obsr-api".into()],
        client_id: client_id.map(str::to_owned),
        scopes: Vec::new(),
        expires_at: None,
        source: TokenSource::Jwt,
        claims,
    }
}

fn rejection(result: Result<Principal, ApiError>, code: &str) {
    let response = result
        .expect_err("identity mapping should be rejected")
        .into_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["x-opensuse-errorcode"], code);
}

fn uncached_identity(pool: &PgPool, config: &ApiOidcConfig) -> Identity {
    Identity::new(pool.clone(), config, Authz::new(pool.clone(), None))
}

async fn user(pool: &PgPool, name: &str) -> Option<User> {
    let login = name.parse().expect("valid repository login");
    let mut conn = pool.acquire().await.expect("acquire repository connection");
    PgUsers
        .get_by_login(&mut conn, &login)
        .await
        .expect("read local account")
}

async fn memberships(pool: &PgPool, id: i64) -> Vec<GroupTitle> {
    let mut conn = pool.acquire().await.expect("acquire repository connection");
    PgGroups
        .groups_of(&mut conn, id)
        .await
        .expect("read local memberships")
        .into_iter()
        .map(|group| group.title)
        .collect()
}

#[tokio::test]
async fn human_profile_and_privileges_sync_without_renaming_account() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let identity = uncached_identity(pool, &oidc_config());
    let initial = json!({
        "account": "alice",
        "name": "Alice",
        "email": "alice@example.test",
        "teams": ["Release", "/ops/admins", "Existing", 42]
    });
    let Principal::User {
        user_id,
        global_roles,
        kind: PrincipalKind::Human,
        ..
    } = identity
        .resolve(verified("alice-sub", None, initial.clone()))
        .await
        .expect("provision new human account")
    else {
        panic!("expected an authenticated human");
    };
    assert_eq!(global_roles, [GlobalRole::Admin, GlobalRole::Moderator]);
    assert_eq!(
        memberships(pool, user_id).await,
        ["Existing", "Release"].map(|name| name.parse::<GroupTitle>().expect("valid group title")),
    );
    let first = user(pool, "alice").await.expect("human account persisted");
    assert_eq!(first.realname.as_deref(), Some("Alice"));
    assert_eq!(first.email.as_deref(), Some("alice@example.test"));

    let mut tx = pool.begin().await.expect("begin local profile edit");
    PgUsers
        .login_upsert(
            &mut tx,
            OidcIdentity {
                issuer: ISSUER,
                subject: "alice-sub",
            },
            &first.login,
            UserProfile {
                realname: Some("Locally changed"),
                email: first.email.as_deref(),
            },
        )
        .await
        .expect("edit profile through the repository");
    tx.commit().await.expect("commit local profile edit");
    let mut current = verified("alice-sub", None, initial);
    current.scopes.push("current-request-scope".into());
    let Principal::User {
        credential: Credential::Bearer(token),
        ..
    } = identity
        .resolve(current)
        .await
        .expect("reuse unchanged mapping")
    else {
        panic!("expected an authenticated principal");
    };
    assert_eq!(token.scopes, ["current-request-scope"]);
    assert_eq!(
        user(pool, "alice")
            .await
            .expect("retained user")
            .realname
            .as_deref(),
        Some("Locally changed"),
        "unchanged identity claims should not overwrite the profile",
    );

    let teams: Vec<_> = std::iter::repeat_n("QA", 999)
        .chain(["release", "Existing", "/ops/admins"])
        .collect();
    let Principal::User {
        user_id: refreshed_id,
        login,
        global_roles,
        ..
    } = identity
        .resolve(verified(
            "alice-sub",
            None,
            json!({
                "account": "alice-renamed", "name": "Alice Renamed", "email": "new@example.test",
                "email_verified": true, "teams": teams
            }),
        ))
        .await
        .expect("refresh the existing human identity")
    else {
        panic!("expected an authenticated principal");
    };
    assert_eq!(refreshed_id, user_id);
    assert_eq!(login.as_str(), "alice");
    assert_eq!(global_roles, [GlobalRole::Staff]);
    assert!(user(pool, "alice-renamed").await.is_none());
    assert_eq!(
        memberships(pool, user_id).await,
        ["QA".parse::<GroupTitle>().expect("valid group title")],
        "case-conflicting and beyond-limit claims must not retain membership",
    );
    let refreshed = user(pool, "alice").await.expect("original login retained");
    assert_eq!(refreshed.realname.as_deref(), Some("Alice Renamed"));
    assert_eq!(refreshed.email.as_deref(), Some("new@example.test"));
    let mut conn = pool.acquire().await.expect("read local roles");
    assert_eq!(
        PgUsers
            .global_roles(&mut conn, user_id)
            .await
            .expect("roles persisted"),
        [GlobalRole::Staff],
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn human_conflicts_cannot_claim_or_modify_reserved_accounts() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let identity = uncached_identity(pool, &oidc_config());
    for claims in [json!({}), json!({"account": "bad/login"})] {
        rejection(
            identity.resolve(verified("invalid", None, claims)).await,
            "invalid_login",
        );
    }
    rejection(
        identity
            .resolve(verified("human", None, json!({"account": "robot"})))
            .await,
        "login_conflict",
    );
    assert!(user(pool, "robot").await.is_none());

    identity
        .resolve(verified(
            "alice",
            None,
            json!({"account": "alice", "name": "Alice"}),
        ))
        .await
        .expect("provision Alice");
    rejection(
        identity
            .resolve(verified("other", None, json!({"account": "alice"})))
            .await,
        "login_conflict",
    );
    rejection(
        identity
            .resolve(verified("alice", Some("builder"), json!({})))
            .await,
        "identity_conflict",
    );
    assert!(user(pool, "robot").await.is_none());
    assert_eq!(
        user(pool, "alice")
            .await
            .expect("Alice still exists")
            .realname
            .as_deref(),
        Some("Alice"),
        "a failed machine mapping must not modify the previously bound account",
    );

    identity
        .resolve(verified("robot-sub", Some("builder"), json!({})))
        .await
        .expect("provision machine login");
    rejection(
        identity
            .resolve(verified(
                "robot-sub",
                None,
                json!({"account": "ordinary", "name": "Must roll back", "teams": ["QA"]}),
            ))
            .await,
        "login_conflict",
    );
    let robot = user(pool, "robot").await.expect("machine account retained");
    assert_eq!(robot.realname, None);
    assert!(memberships(pool, robot.id).await.is_empty());
    assert!(user(pool, "ordinary").await.is_none());
    db.close().await;
}

#[tokio::test]
async fn machines_bind_one_subject_and_leave_local_roles_and_groups_unchanged() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let config = oidc_config();
    let identity = uncached_identity(pool, &config);
    let machine_claims = json!({"account": "ignored", "name": "ignored", "teams": ["/ops/admins"]});
    let (first, second) = tokio::join!(
        identity.resolve(verified(
            "machine-a",
            Some("builder"),
            machine_claims.clone()
        )),
        identity.resolve(verified(
            "machine-b",
            Some("builder"),
            machine_claims.clone()
        )),
    );
    let (winner, rejected, subject) = match (first, second) {
        (Ok(principal), Err(error)) => (principal, error, "machine-a"),
        (Err(error), Ok(principal)) => (principal, error, "machine-b"),
        results => panic!("only one machine subject may acquire a binding: {results:?}"),
    };
    rejection(Err(rejected), "identity_conflict");
    let Principal::User {
        user_id: winner_id,
        login,
        kind: PrincipalKind::Machine,
        ..
    } = winner
    else {
        panic!("expected an authenticated machine");
    };
    assert_eq!(login.as_str(), "robot");
    let robot = user(pool, "robot")
        .await
        .expect("machine account was provisioned");
    assert_eq!(winner_id, robot.id);

    let mut tx = pool
        .begin()
        .await
        .expect("begin local machine role assignment");
    let local_group = "Existing".parse().expect("valid group title");
    PgGroups
        .sync_from_idp(&mut tx, &local_group, None)
        .await
        .expect("create existing machine group");
    PgGroups
        .sync_memberships(&mut tx, winner_id, std::slice::from_ref(&local_group))
        .await
        .expect("assign existing machine group");
    PgUsers
        .replace_global_roles(&mut tx, winner_id, &[GlobalRole::Staff])
        .await
        .expect("assign local machine role");
    tx.commit().await.expect("commit machine role assignment");

    let uncached = uncached_identity(pool, &config);
    let Principal::User {
        user_id,
        global_roles,
        ..
    } = uncached
        .resolve(verified(subject, Some("builder"), machine_claims.clone()))
        .await
        .expect("reuse the winning subject's existing binding")
    else {
        panic!("expected the bound machine principal");
    };
    assert_eq!(user_id, winner_id);
    assert_eq!(global_roles, [GlobalRole::Staff]);
    assert_eq!(memberships(pool, user_id).await, [local_group]);
    let mut tx = pool.begin().await.expect("begin suspending the machine");
    PgUsers
        .set_suspended(&mut tx, user_id, Suspension::Suspend)
        .await
        .expect("suspend machine");
    tx.commit().await.expect("commit machine suspension");
    rejection(
        uncached_identity(pool, &config)
            .resolve(verified(subject, Some("builder"), machine_claims))
            .await,
        "inactive_user",
    );
    db.close().await;
}

#[tokio::test]
async fn explicit_unverified_email_is_not_stored_and_suspension_rolls_back_sync() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let identity = uncached_identity(pool, &oidc_config());
    identity
        .resolve(verified(
            "alice",
            None,
            json!({
                "account": "alice", "name": "Alice", "email": "unverified@example.test",
                "email_verified": false
            }),
        ))
        .await
        .expect("provision a human without a verified address");
    let alice = user(pool, "alice").await.expect("Alice exists");
    assert_eq!(alice.email, None);
    let mut tx = pool.begin().await.expect("begin suspending Alice");
    PgUsers
        .set_suspended(&mut tx, alice.id, Suspension::Suspend)
        .await
        .expect("suspend Alice");
    tx.commit().await.expect("commit suspension");

    rejection(
        identity
            .resolve(verified(
                "alice",
                None,
                json!({"account": "alice", "name": "Must roll back", "teams": ["QA"]}),
            ))
            .await,
        "inactive_user",
    );
    assert_eq!(
        user(pool, "alice")
            .await
            .expect("Alice still exists")
            .realname
            .as_deref(),
        Some("Alice"),
    );
    assert!(memberships(pool, alice.id).await.is_empty());
    db.close().await;
}
