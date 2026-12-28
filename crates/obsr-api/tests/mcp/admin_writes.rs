use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository};
use obsr_model::types::GlobalRole;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

use super::{Fixture, RO_AUDIENCE, RW_AUDIENCE, sign};

const INSTANCE: &str = "obsr_instance_write";
const SCM: &str = "obsr_scm_write";
const SCM_ADMIN: &str = "obsr_scm_admin_write";
const PROJECT: &str = "home:alice:admin-writes";
const PACKAGE: &str = "demo";
const PROJECT_SCOPE: &str = "project=home:alice:admin-writes";
const PACKAGE_SCOPE: &str = "project=home:alice:admin-writes&package=demo";
const CREDENTIAL: &str = "mcp-git";
const HOST: &str = "git.example.com";
const DOMAIN: &str = "mcp-trust";
const ABSENT: &str = "\"0\"";

struct Session<'a> {
    fixture: &'a Fixture,
    client: Client,
    token: String,
}

impl<'a> Session<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            client: fixture.tls.client(Some(fixture.tls.identity())),
            token: fixture.token(json!(RW_AUDIENCE)),
        }
    }

    async fn write(&self, tool: &str, action: &str, mut args: Value) -> (StatusCode, Value) {
        args["action"] = json!(action);
        let response = self
            .client
            .post(format!(
                "{}/internal/mcp/v1/rw/write/{tool}/{action}",
                self.fixture.url
            ))
            .bearer_auth(&self.token)
            .json(&args)
            .send()
            .await
            .expect("internal write");
        let status = response.status();
        let bytes = response.bytes().await.expect("write result");
        let envelope = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "{action}: expected an envelope, got {status}: {error}: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, envelope)
    }

    async fn expect_write(
        &self,
        tool: &str,
        action: &str,
        args: Value,
        expected: StatusCode,
    ) -> Value {
        let (status, envelope) = self.write(tool, action, args).await;
        assert_eq!(status, expected, "{action}: {envelope}");
        envelope
    }

    async fn read(&self, path: &str) -> Value {
        let response = self
            .fixture
            .read(
                &self.client,
                &format!("/internal/mcp/v1/ro/read/{path}"),
                &self.fixture.token(json!(RO_AUDIENCE)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.json().await.expect("read envelope")
    }
}

async fn setup_targets(fixture: &Fixture) {
    fixture
        .put_source(
            "/source/home:alice:admin-writes/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    fixture
        .put_source("/source/home:alice:admin-writes/demo/_meta", "<package/>")
        .await;
}

fn register_args() -> Value {
    json!({"body": json!({"name": CREDENTIAL, "host": HOST, "port": 443, "path_prefix": "/team"}).to_string()})
}

fn project_grant_args() -> Value {
    json!({"name": CREDENTIAL, "project": PROJECT})
}

fn domain_grant_args() -> Value {
    json!({"name": CREDENTIAL, "domain": DOMAIN})
}

fn add_origin_args() -> Value {
    json!({"body": json!({"host": HOST, "port": 443}).to_string()})
}

fn remove_origin_args() -> Value {
    json!({"host": HOST, "port": "443"})
}

#[tokio::test]
async fn regular_users_and_maintainers_cannot_use_management_tools() {
    let fixture = Fixture::start_with_source_store(true).await;
    setup_targets(&fixture).await;
    let maintainer = Session::new(&fixture);
    let mut tx = fixture
        .db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin identity fixture");
    PgUsers
        .login_upsert(
            &mut tx,
            OidcIdentity {
                issuer: &fixture.issuer,
                subject: "bob-subject",
            },
            &"bob".parse().expect("Bob login"),
            UserProfile::default(),
        )
        .await
        .expect("seed ordinary user");
    tx.commit().await.expect("commit identity fixture");
    let mut claims = fixture.claims(json!(RW_AUDIENCE));
    claims["sub"] = json!("bob-subject");
    claims["preferred_username"] = json!("bob");
    let ordinary = Session {
        token: sign(&fixture.key, &claims),
        ..Session::new(&fixture)
    };

    for actor in [&ordinary, &maintainer] {
        let actions = [
            (
                INSTANCE,
                "put_configuration",
                json!({"if_match": "\"invalid\"", "body": "{}"}),
            ),
            (
                INSTANCE,
                "update_configuration",
                json!({"if_match": "\"invalid\"", "body": "<configuration/>"}),
            ),
            (SCM_ADMIN, "register_scm_credential", register_args()),
            (
                SCM_ADMIN,
                "delete_scm_credential",
                json!({"name": CREDENTIAL}),
            ),
            (
                SCM_ADMIN,
                "grant_project_scm_credential",
                project_grant_args(),
            ),
            (
                SCM_ADMIN,
                "revoke_project_scm_credential",
                project_grant_args(),
            ),
            (
                SCM_ADMIN,
                "grant_domain_scm_credential",
                domain_grant_args(),
            ),
            (
                SCM_ADMIN,
                "revoke_domain_scm_credential",
                domain_grant_args(),
            ),
            (SCM_ADMIN, "add_egress_origin", add_origin_args()),
            (SCM_ADMIN, "remove_egress_origin", remove_origin_args()),
        ];
        for (tool, action, args) in actions {
            actor
                .expect_write(tool, action, args, StatusCode::FORBIDDEN)
                .await;
        }
    }
    let actions = [
        (
            "put_project_scmsync",
            json!({"project": PROJECT, "if_match": ABSENT, "body": r#"{"url":null}"#}),
        ),
        (
            "put_package_scmsync",
            json!({"project": PROJECT, "package": PACKAGE, "if_match": ABSENT, "body": r#"{"url":null}"#}),
        ),
        ("sync_project_scmsync", json!({"project": PROJECT})),
        (
            "sync_package_scmsync",
            json!({"project": PROJECT, "package": PACKAGE}),
        ),
        ("sync_project", json!({"project": PROJECT})),
    ];
    for (action, args) in actions {
        ordinary
            .expect_write(SCM, action, args, StatusCode::FORBIDDEN)
            .await;
    }
}

fn conditional_winner(
    first: (StatusCode, Value),
    second: (StatusCode, Value),
) -> (bool, Value, Value) {
    match (first.0, second.0) {
        (StatusCode::OK, StatusCode::PRECONDITION_FAILED) => (true, first.1, second.1),
        (StatusCode::PRECONDITION_FAILED, StatusCode::OK) => (false, second.1, first.1),
        _ => panic!("expected one commit and one stale writer: {first:?}, {second:?}"),
    }
}

#[tokio::test]
async fn instance_xml_and_json_share_the_same_conditional_write_lock() {
    let fixture = Fixture::start().await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let admin = Session::new(&fixture);
    let xml = "obsr_instance_read/configuration";
    let json = "obsr_instance_read/get_configuration";
    let xml_read = admin.read(xml).await;
    let json_read = admin.read(json).await;
    let revision = xml_read["revision"]
        .as_str()
        .expect("XML configuration revision");
    assert_eq!(json_read["revision"], revision);

    let xml_body = "<configuration><title>XML writer</title><schedulers><arch>aarch64</arch></schedulers></configuration>";
    let json_body = r#"{"title":"JSON writer","schedulers":["x86_64"]}"#;
    for (action, body) in [
        ("update_configuration", xml_body),
        ("put_configuration", json_body),
    ] {
        let result = admin
            .expect_write(
                INSTANCE,
                action,
                json!({"body": body}),
                StatusCode::PRECONDITION_REQUIRED,
            )
            .await;
        assert_eq!(result["data"]["code"], "precondition_required");
    }

    let (first, second) = tokio::join!(
        admin.write(
            INSTANCE,
            "update_configuration",
            json!({"if_match": revision, "body": xml_body})
        ),
        admin.write(
            INSTANCE,
            "put_configuration",
            json!({"if_match": revision, "body": json_body})
        ),
    );
    let (xml_won, written, stale) = conditional_winner(first, second);
    let current = admin.read(json).await;
    assert_eq!(current["data"]["schedulers"], json!([]));
    assert_eq!(
        current["data"]["title"],
        if xml_won { "XML writer" } else { "JSON writer" }
    );
    assert_ne!(current["revision"], revision);
    assert_eq!(written["revision"], current["revision"]);
    assert_eq!(stale["data"]["code"], "precondition_failed");
    assert_eq!(stale["data"]["current_revision"], current["revision"]);
    assert_eq!(admin.read(xml).await["revision"], current["revision"]);
}

#[tokio::test]
async fn project_and_package_scmsync_conditionally_replace_only_the_direct_url() {
    let fixture = Fixture::start_with_source_store(true).await;
    setup_targets(&fixture).await;
    let maintainer = Session::new(&fixture);
    let cases = [
        (
            "put_package_scmsync",
            "sync_package_scmsync",
            "get_package_scmsync",
            PACKAGE_SCOPE,
            json!({"project": PROJECT, "package": PACKAGE}),
        ),
        (
            "put_project_scmsync",
            "sync_project_scmsync",
            "get_project_scmsync",
            PROJECT_SCOPE,
            json!({"project": PROJECT}),
        ),
    ];
    for (put, sync, get, scope, target) in cases {
        let path = format!("obsr_scm_read/{get}?{scope}");
        let absent = maintainer.read(&path).await;
        assert_eq!(absent["revision"], ABSENT);
        assert!(absent["data"]["source"].is_null());
        let mut missing_condition = target.clone();
        missing_condition["body"] = json!(r#"{"url":null}"#);
        let result = maintainer
            .expect_write(
                SCM,
                put,
                missing_condition,
                StatusCode::PRECONDITION_REQUIRED,
            )
            .await;
        assert_eq!(result["data"]["code"], "precondition_required");

        let replace = |url, revision: &Value| {
            let mut args = target.clone();
            args["if_match"] = revision.clone();
            args["body"] = json!(json!({"url": url}).to_string());
            args
        };
        let url_a = "https://git.example.com/team/first.git#main";
        let url_b = "https://git.example.com/team/second.git#main";
        let (first, second) = tokio::join!(
            maintainer.write(SCM, put, replace(Some(url_a), &absent["revision"])),
            maintainer.write(SCM, put, replace(Some(url_b), &absent["revision"])),
        );
        let (first_won, written, stale) = conditional_winner(first, second);
        let current = maintainer.read(&path).await;
        assert_eq!(written["revision"], current["revision"]);
        assert_eq!(
            current["data"]["source"]["url"],
            if first_won { url_a } else { url_b }
        );
        assert_ne!(current["revision"], ABSENT);
        assert_eq!(stale["data"]["code"], "precondition_failed");
        assert_eq!(stale["data"]["current_revision"], current["revision"]);

        maintainer
            .expect_write(SCM, sync, target.clone(), StatusCode::ACCEPTED)
            .await;
        if sync == "sync_project_scmsync" {
            maintainer
                .expect_write(SCM, "sync_project", target.clone(), StatusCode::OK)
                .await;
        }
        assert_eq!(
            maintainer.read(&path).await["revision"],
            current["revision"]
        );
        let removed = maintainer
            .expect_write(
                SCM,
                put,
                replace(None, &current["revision"]),
                StatusCode::OK,
            )
            .await;
        assert_eq!(removed["revision"], ABSENT);
        assert!(removed["data"]["source"].is_null());

        fixture.set_roles(&[GlobalRole::Admin]).await;
        let configured = maintainer
            .expect_write(
                SCM,
                put,
                replace(Some(url_b), &removed["revision"]),
                StatusCode::OK,
            )
            .await;
        maintainer
            .expect_write(SCM, sync, target.clone(), StatusCode::ACCEPTED)
            .await;
        if sync == "sync_project_scmsync" {
            maintainer
                .expect_write(SCM, "sync_project", target.clone(), StatusCode::OK)
                .await;
        }
        maintainer
            .expect_write(
                SCM,
                put,
                replace(None, &configured["revision"]),
                StatusCode::OK,
            )
            .await;
        fixture.set_roles(&[]).await;
    }
}

#[tokio::test]
async fn credential_delete_confirmation_tracks_grant_targets_not_just_the_count() {
    let fixture = Fixture::start_with_source_store(true).await;
    setup_targets(&fixture).await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let admin = Session::new(&fixture);
    admin
        .expect_write(
            "obsr_yocto_write",
            "create_yocto_domain",
            json!({"body": json!({"name": DOMAIN, "quota_bytes": 1200}).to_string()}),
            StatusCode::CREATED,
        )
        .await;
    admin
        .expect_write(
            SCM_ADMIN,
            "register_scm_credential",
            register_args(),
            StatusCode::CREATED,
        )
        .await;
    admin
        .expect_write(
            SCM_ADMIN,
            "grant_project_scm_credential",
            project_grant_args(),
            StatusCode::OK,
        )
        .await;
    admin
        .expect_write(
            SCM_ADMIN,
            "grant_domain_scm_credential",
            domain_grant_args(),
            StatusCode::OK,
        )
        .await;
    admin
        .expect_write(
            SCM_ADMIN,
            "revoke_domain_scm_credential",
            domain_grant_args(),
            StatusCode::OK,
        )
        .await;
    let confirm = |id: &Value| json!({"name": CREDENTIAL, "confirmation_id": id});
    let preview = admin
        .expect_write(
            SCM_ADMIN,
            "delete_scm_credential",
            json!({"name": CREDENTIAL}),
            StatusCode::OK,
        )
        .await;
    let confirmation = &preview["data"]["confirmation"];
    assert_eq!(preview["data"]["outcome"], "confirmation_required");
    assert_eq!(
        confirmation["targets"],
        json!([{"name": CREDENTIAL, "grant_count": 1}])
    );

    admin
        .expect_write(
            SCM_ADMIN,
            "revoke_project_scm_credential",
            project_grant_args(),
            StatusCode::OK,
        )
        .await;
    admin
        .expect_write(
            SCM_ADMIN,
            "grant_domain_scm_credential",
            domain_grant_args(),
            StatusCode::OK,
        )
        .await;
    let stale = admin
        .expect_write(
            SCM_ADMIN,
            "delete_scm_credential",
            confirm(&confirmation["id"]),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
    let replacement = &stale["data"]["confirmation"];
    assert_eq!(stale["data"]["code"], "confirmation_stale");
    assert_eq!(replacement["targets"], confirmation["targets"]);
    assert_eq!(
        admin.read("obsr_scm_read/list_scm_credentials").await["data"][0]["domain_grants"],
        json!([DOMAIN]),
    );

    let args = confirm(&replacement["id"]);
    let committed = admin
        .expect_write(
            SCM_ADMIN,
            "delete_scm_credential",
            args.clone(),
            StatusCode::OK,
        )
        .await;
    assert_eq!(committed["data"]["outcome"], "committed");
    let replay = admin
        .expect_write(
            SCM_ADMIN,
            "delete_scm_credential",
            args,
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(replay["data"]["code"], "confirmation_invalid");
    assert_eq!(
        admin.read("obsr_scm_read/list_scm_credentials").await["data"],
        json!([])
    );
}

#[tokio::test]
async fn admins_can_add_and_remove_exact_egress_origins() {
    let fixture = Fixture::start().await;
    fixture.set_roles(&[GlobalRole::Admin]).await;
    let admin = Session::new(&fixture);
    let list = "obsr_scm_read/list_egress_origins";
    admin
        .expect_write(
            SCM_ADMIN,
            "add_egress_origin",
            add_origin_args(),
            StatusCode::CREATED,
        )
        .await;
    let added = admin.read(list).await;
    assert_eq!(added["data"][0]["host"], HOST);
    assert_eq!(added["data"][0]["port"], 443);
    admin
        .expect_write(
            SCM_ADMIN,
            "remove_egress_origin",
            remove_origin_args(),
            StatusCode::OK,
        )
        .await;
    assert_eq!(admin.read(list).await["data"], json!([]));
}
