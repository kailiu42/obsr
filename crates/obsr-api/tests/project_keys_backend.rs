//! HTTP signing-key contracts backed by PostgreSQL without a signer service.

#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::http::{Method, StatusCode, header};
use obsr_api::ReadOnlyKeys;
use obsr_backend::SigningKeys;
use obsr_db::{
    sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret},
    source::projects::{PgProjects, ProjectRepository},
};
use obsr_model::xml::{
    self, ApiStatus,
    keyinfo::{KeyInfo, PublicKey},
    status::StatusItem,
};
use support::{ADMIN, SourceApi};
use time::OffsetDateTime;

const FACTORY: &str = "Factory";
const ROLLING: &str = "Factory:Rolling";
const PROJECT_META: &str = "<project><title/><description/></project>";

struct KeyFixture {
    armored: &'static str,
    key_id: &'static str,
    fingerprint: &'static str,
    user_id: &'static str,
    key_size: u16,
    expires: Option<i64>,
}

// Metadata comes from the offline public exports, independently of the parser under test.
const PROJECT_KEY: KeyFixture = KeyFixture {
    armored: include_str!("data/keys/project.asc"),
    key_id: "4ddb28eaf9237e5c",
    fingerprint: "b227 e1c8 428e 41e6 7e16 8550 4ddb 28ea f923 7e5c",
    user_id: "OBSR Test project <project@example.test>",
    key_size: 2048,
    expires: Some(2_019_427_200),
};

const ANCESTOR_KEY: KeyFixture = KeyFixture {
    armored: include_str!("data/keys/ancestor.asc"),
    key_id: "b2f6630d47d8d9ea",
    fingerprint: "1f72 488b 0556 7457 786d dea4 b2f6 630d 47d8 d9ea",
    user_id: "OBSR Test ancestor <ancestor@example.test>",
    key_size: 3072,
    expires: Some(2_334_787_200),
};

const GLOBAL_KEY: KeyFixture = KeyFixture {
    armored: include_str!("data/keys/global.asc"),
    key_id: "3286dada676c0786",
    fingerprint: "f80b de77 6d26 0fe0 0359 71dc 3286 dada 676c 0786",
    user_id: "OBSR Test global <global@example.test>",
    key_size: 2048,
    expires: None,
};

async fn seed_keys(api: &SourceApi, keys: &[(Option<&str>, &KeyFixture)]) {
    let mut tx = api.db().pool().begin().await.expect("begin key setup");
    // The repository requires an envelope, but public lookup never reads it.
    let envelope = WrappedSecret::new("unused".into(), vec![1]);
    for &(owner, key) in keys {
        let project_id = if let Some(name) = owner {
            let name = name.parse().expect("valid fixture project name");
            let project = PgProjects
                .get_by_name(&mut tx, &name)
                .await
                .expect("look up fixture project");
            Some(project.expect("fixture project exists").id)
        } else {
            None
        };
        let fingerprint = key.fingerprint.replace(' ', "").to_ascii_uppercase();
        PgSigningKeys
            .create_or_replace(
                &mut tx,
                project_id,
                &NewSigningKey {
                    fingerprint: &fingerprint,
                    algorithm: "RSA",
                    key_size: i32::from(key.key_size),
                    user_id: key.user_id,
                    public_key: key.armored,
                    ssl_certificate: None,
                    expires_at: key.expires.map(|expires| {
                        OffsetDateTime::from_unix_timestamp(expires)
                            .expect("fixture key expiration")
                    }),
                },
                &envelope,
            )
            .await
            .expect("install public key fixture");
    }
    tx.commit().await.expect("commit key setup");
}

#[tokio::test]
async fn read_only_keys_keep_scope_and_armor_without_a_signer() {
    let api = SourceApi::configured(None, |api, db| {
        api.with_signing_keys(Arc::new(ReadOnlyKeys(SigningKeys::read_only(db.clone()))))
    })
    .await;
    let cases = [
        (FACTORY, Some(FACTORY), &ANCESTOR_KEY),
        (ROLLING, Some(ROLLING), &PROJECT_KEY),
        ("Factory:Rolling:Build", Some(ROLLING), &PROJECT_KEY),
        ("Factory:Tools", Some(FACTORY), &ANCESTOR_KEY),
        ("Factory:Tools:Build", Some(FACTORY), &ANCESTOR_KEY),
        ("Unrelated", None, &GLOBAL_KEY),
    ];
    for (project, _, _) in cases {
        api.call(
            Method::PUT,
            &format!("/source/{project}/_meta"),
            Some(ADMIN),
            PROJECT_META,
        )
        .await
        .assert_ok();
    }
    seed_keys(
        &api,
        &[
            (Some(FACTORY), &ANCESTOR_KEY),
            (Some(ROLLING), &PROJECT_KEY),
            (None, &GLOBAL_KEY),
        ],
    )
    .await;

    api.call(
        Method::POST,
        &format!("/source/{ROLLING}?cmd=createkey"),
        Some(ADMIN),
        "",
    )
    .await
    .assert_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_service_unavailable",
    );

    for (project, owner, key) in cases {
        let response = api
            .call(
                Method::GET,
                &format!("/source/{project}/_keyinfo"),
                Some(ADMIN),
                "",
            )
            .await;
        response.assert_status(StatusCode::OK);
        let content_type = response.headers[header::CONTENT_TYPE]
            .to_str()
            .expect("keyinfo content type");
        assert_eq!(content_type.split(';').next(), Some("application/xml"));
        let info: KeyInfo = xml::from_str_strict(response.text()).expect("OBS keyinfo");
        assert_eq!(
            info,
            KeyInfo {
                project: owner.map(|name| name.parse().expect("valid key owner")),
                public_key: Some(PublicKey {
                    key_id: Some(key.key_id.into()),
                    user_id: Some(key.user_id.into()),
                    algorithm: Some("rsa".into()),
                    key_size: Some(key.key_size.into()),
                    expires: key.expires,
                    fingerprint: Some(key.fingerprint.into()),
                    content: Some(key.armored.into()),
                    curve: None,
                }),
                certificate: None,
            },
            "keyinfo for {project}"
        );

        let response = api
            .call(
                Method::GET,
                &format!("/source/{project}/_pubkey"),
                Some(ADMIN),
                "",
            )
            .await;
        if owner == Some(project) {
            response.assert_status(StatusCode::OK);
            assert_eq!(response.headers[header::CONTENT_TYPE], "text/plain");
            assert_eq!(response.text(), key.armored, "pubkey for {project}");
        } else {
            response.assert_error(StatusCode::NOT_FOUND, "not_found");
            let status: ApiStatus = xml::from_str(response.text()).expect("OBS status");
            assert!(
                status.items.contains(&StatusItem::Summary(format!(
                    "{project}: no pubkey available"
                ))),
                "pubkey error for {project}: {status:?}"
            );
        }
    }

    api.close().await;
}

#[tokio::test]
async fn enforced_project_creation_accepts_an_ancestor_key_but_not_a_global_key() {
    let api = SourceApi::configured(None, |api, db| {
        api.with_signing_keys(Arc::new(ReadOnlyKeys(SigningKeys::read_only(db.clone()))))
    })
    .await;
    api.call(
        Method::PUT,
        &format!("/source/{FACTORY}/_meta"),
        Some(ADMIN),
        PROJECT_META,
    )
    .await
    .assert_ok();
    seed_keys(&api, &[(None, &GLOBAL_KEY)]).await;
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><enforce_project_keys>on</enforce_project_keys></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);

    for project in ["Unrelated", ROLLING] {
        api.call(
            Method::PUT,
            &format!("/source/{project}/_meta"),
            Some(ADMIN),
            PROJECT_META,
        )
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );

        let mut conn = api.db().pool().acquire().await.expect("connect for lookup");
        let name = project.parse().expect("valid fixture project name");
        assert!(
            PgProjects
                .get_by_name(&mut conn, &name)
                .await
                .expect("look up rejected project")
                .is_none(),
            "rejected project {project} was persisted"
        );
    }

    seed_keys(&api, &[(Some(FACTORY), &ANCESTOR_KEY)]).await;
    api.call(
        Method::PUT,
        &format!("/source/{ROLLING}/_meta"),
        Some(ADMIN),
        PROJECT_META,
    )
    .await
    .assert_ok();

    api.close().await;
}

#[tokio::test]
async fn enforced_deletion_uses_the_real_parent_key_before_requiring_a_signer() {
    const FACTORY_PUBKEY: &str = "/source/Factory/_pubkey";
    const ROLLING_PUBKEY: &str = "/source/Factory:Rolling/_pubkey";
    const KEY_REQUIRED: &str = "must have a key for signing in this or upper project";

    let api = SourceApi::configured(None, |api, db| {
        api.with_signing_keys(Arc::new(ReadOnlyKeys(SigningKeys::read_only(db.clone()))))
    })
    .await;
    for project in [FACTORY, ROLLING] {
        api.call(
            Method::PUT,
            &format!("/source/{project}/_meta"),
            Some(ADMIN),
            PROJECT_META,
        )
        .await
        .assert_ok();
    }
    seed_keys(&api, &[(None, &GLOBAL_KEY)]).await;
    let parent_key = api
        .call(Method::GET, "/source/Factory/_keyinfo", Some(ADMIN), "")
        .await;
    parent_key.assert_status(StatusCode::OK);
    let info: KeyInfo = xml::from_str_strict(parent_key.text()).expect("OBS keyinfo");
    assert_eq!(info.project, None);
    let global = info.public_key.expect("parent resolves to the global key");
    assert_eq!(global.content.as_deref(), Some(GLOBAL_KEY.armored));

    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><enforce_project_keys>on</enforce_project_keys></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);

    api.call(Method::DELETE, ROLLING_PUBKEY, Some(ADMIN), "")
        .await
        .assert_rescued_backend_error(StatusCode::BAD_REQUEST, KEY_REQUIRED);

    seed_keys(&api, &[(Some(FACTORY), &ANCESTOR_KEY)]).await;
    api.call(Method::DELETE, ROLLING_PUBKEY, Some(ADMIN), "")
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    api.call(Method::DELETE, FACTORY_PUBKEY, Some(ADMIN), "")
        .await
        .assert_rescued_backend_error(StatusCode::BAD_REQUEST, KEY_REQUIRED);
    api.close().await;
}
