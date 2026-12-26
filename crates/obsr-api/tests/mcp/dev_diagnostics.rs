use std::{fs, panic::AssertUnwindSafe, process::Command};

use futures_util::FutureExt as _;
use obsr_db::{
    auth::users::{OidcIdentity, PgUsers, UserRepository as _},
    testing::TestDb,
};
use obsr_model::types::GlobalRole;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool, postgres::PgPoolOptions};

use super::{Fixture, MACHINE, RO_AUDIENCE, RO_PRINCIPAL, RW_AUDIENCE, RW_PRINCIPAL, sign};

const ACTIONS: [&str; 6] = [
    "pods",
    "events",
    "container_log",
    "pg_activity",
    "pg_locks",
    "pg_backlog",
];
const PASSWORD: &str = "fixture-only-dev-diagnostics";
const CHILD: &str = "OBSR_TEST_DEV_DIAGNOSTICS_CHILD";

fn route(mode: &str, action: &str) -> String {
    format!("/internal/mcp/v1/{mode}/read/obsr_diag_dev_read/{action}")
}

#[tokio::test]
async fn dev_routes_and_grant_disappear_by_default() {
    let fixture = Fixture::start().await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    for (mode, principal, audience) in [
        ("ro", RO_PRINCIPAL, RO_AUDIENCE),
        ("rw", RW_PRINCIPAL, RW_AUDIENCE),
    ] {
        let token = fixture.token(json!(audience));
        let principal: Value = fixture
            .read(&client, principal, &token)
            .await
            .json()
            .await
            .expect("principal");
        assert_eq!(principal["admin"], true);
        assert_eq!(principal["dev_allowed"], false);
        for action in ACTIONS {
            assert_eq!(
                fixture
                    .read(&client, &route(mode, action), &token)
                    .await
                    .status(),
                StatusCode::NOT_FOUND
            );
        }
    }
}

#[tokio::test]
async fn dev_opt_in_rechecks_grants_and_uses_only_the_dedicated_role() {
    // Isolate real startup environment variables from concurrently running tests.
    if std::env::var_os(CHILD).is_none() {
        let result = Command::new(std::env::current_exe().expect("integration test binary"))
            .args([
                "--exact",
                "dev_diagnostics::dev_opt_in_rechecks_grants_and_uses_only_the_dedicated_role",
            ])
            .env(CHILD, "1")
            .env("OBSR_API_DEV_DEBUG", "true")
            .env("OBSR_DEPLOY_ENVIRONMENT", "test")
            .output()
            .expect("start isolated dev API test");
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }

    let db = TestDb::start().await;
    let owner = db.db().pool().clone();
    let role = format!("obsr_diag_{}", uuid::Uuid::new_v4().simple());
    let files = tempfile::tempdir().expect("fixture credential directory");
    let password = files.path().join("pg-secret");
    fs::write(&password, PASSWORD).expect("write fixture password");
    let config = format!(
        "  dev_debug:
    grants: [alice]
    kubernetes:
      namespaces: [dev-jobs]
      release: fixture
      token_file: '{}'
      ca_file: '{}'
    database:
      username: {role}
      password_file: '{}'
",
        files.path().join("missing-token").display(),
        files.path().join("missing-ca").display(),
        password.display(),
    );
    let fixture = Fixture::start_with_config(db, false, None, &config, |api, _| api).await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{PASSWORD}';
         GRANT USAGE ON SCHEMA obsr_dev_diagnostics TO {role};
         GRANT SELECT ON obsr_dev_diagnostics.activity, obsr_dev_diagnostics.locks,
            obsr_dev_diagnostics.backlog TO {role}"
    )))
    .execute(&owner)
    .await
    .expect("opt in fixture role");

    let result = AssertUnwindSafe(exercise(&fixture, &owner, &role))
        .catch_unwind()
        .await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP OWNED BY {role}; DROP ROLE {role}"
    )))
    .execute(&owner)
    .await
    .expect("remove fixture role and grants");
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn exercise(fixture: &Fixture, owner: &PgPool, role: &str) {
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let rw = fixture.token(json!(RW_AUDIENCE));
    for (mode, token) in [("ro", &ro), ("rw", &rw)] {
        expect(
            fixture,
            &client,
            mode,
            "pg_locks?cursor=bogus",
            token,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    fixture.set_roles(&[GlobalRole::Admin]).await;

    let mut tx = owner.begin().await.expect("role change transaction");
    let machine = PgUsers
        .get_by_identity(
            &mut tx,
            OidcIdentity {
                issuer: &fixture.issuer,
                subject: MACHINE,
            },
        )
        .await
        .expect("lookup machine")
        .expect("machine identity");
    PgUsers
        .replace_global_roles(&mut tx, machine.id, &[GlobalRole::Admin])
        .await
        .expect("promote machine");
    tx.commit().await.expect("commit machine role");
    let mut claims = fixture.claims(json!(RO_AUDIENCE));
    claims["sub"] = json!(MACHINE);
    claims["azp"] = json!("obsr-builder");
    claims["preferred_username"] = json!("builder");
    let unlisted = sign(&fixture.key, &claims);
    let principal: Value = fixture
        .read(&client, RO_PRINCIPAL, &unlisted)
        .await
        .json()
        .await
        .expect("machine principal");
    assert_eq!(principal["admin"], true);
    assert_eq!(principal["dev_allowed"], false);
    expect(
        fixture,
        &client,
        "ro",
        "pg_locks",
        &unlisted,
        StatusCode::FORBIDDEN,
    )
    .await;

    let principal: Value = fixture
        .read(&client, RO_PRINCIPAL, &ro)
        .await
        .json()
        .await
        .expect("granted principal");
    assert_eq!(principal["dev_allowed"], true);
    for (mode, token) in [("ro", &ro), ("rw", &rw)] {
        for action in [
            "pg_activity?sql=select",
            "pg_locks?cursor=bogus",
            "pods?namespace=dev-jobs&watch=true",
        ] {
            expect(
                fixture,
                &client,
                mode,
                action,
                token,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    }
    expect(
        fixture,
        &client,
        "rw",
        "pods?namespace=kube-system",
        &rw,
        StatusCode::FORBIDDEN,
    )
    .await;
    let missing: Value = expect(
        fixture,
        &client,
        "rw",
        "pods?namespace=dev-jobs",
        &rw,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await
    .json()
    .await
    .expect("missing kube provenance");
    assert_eq!(missing["data"]["sources"][0]["name"], "kubernetes_dev");
    assert!(missing["data"]["result"].is_null());

    let reader = PgPoolOptions::new()
        .connect_with(
            (*owner.connect_options())
                .clone()
                .username(role)
                .password(PASSWORD),
        )
        .await
        .expect("diagnostic role login");
    let denied = sqlx::query("SELECT id FROM build_jobs LIMIT 1")
        .execute(&reader)
        .await
        .expect_err("no base table access");
    assert_eq!(
        denied
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
    reader.close().await;
    for action in ["pg_activity", "pg_locks", "pg_backlog"] {
        let snapshot: Value = expect(fixture, &client, "ro", action, &ro, StatusCode::OK)
            .await
            .json()
            .await
            .expect("diagnostic snapshot");
        assert_eq!(snapshot["data"]["sources"][0]["name"], "postgresql_dev");
        assert_eq!(snapshot["data"]["sources"][0]["state"], "fresh");
        assert!(snapshot["data"]["result"].is_object());
    }
    sqlx::query(AssertSqlSafe(format!(
        "REVOKE SELECT ON obsr_dev_diagnostics.locks FROM {role}"
    )))
    .execute(owner)
    .await
    .expect("revoke view grant");
    let unavailable: Value = expect(
        fixture,
        &client,
        "ro",
        "pg_locks",
        &ro,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await
    .json()
    .await
    .expect("unavailable provenance");
    assert_eq!(unavailable["data"]["sources"][0]["state"], "unavailable");
    assert!(unavailable["data"]["result"].is_null());

    expect(fixture, &client, "ro", "pg_activity", &ro, StatusCode::OK).await;
    expect(
        fixture,
        &client,
        "ro",
        "pg_activity",
        &ro,
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await;
    expect(fixture, &client, "rw", "pg_activity", &rw, StatusCode::OK).await;
    fixture.set_roles(&[]).await;
    expect(
        fixture,
        &client,
        "rw",
        "pg_activity",
        &rw,
        StatusCode::FORBIDDEN,
    )
    .await;
}

async fn expect(
    fixture: &Fixture,
    client: &Client,
    mode: &str,
    action: &str,
    token: &str,
    status: StatusCode,
) -> reqwest::Response {
    let response = fixture.read(client, &route(mode, action), token).await;
    assert_eq!(response.status(), status, "{mode}/{action}");
    response
}
