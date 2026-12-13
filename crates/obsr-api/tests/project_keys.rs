#[path = "support/signing.rs"]
mod signing;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::http::{Method, StatusCode, header};
use obsr_backend::{KeyOwner, ProjectKey, PublicKeyInfo, SigningError};
use obsr_db::{
    auth::users::{PgUsers, Suspension, UserRepository},
    sign::SigningKeyError,
    source::projects::ProjectError,
};
use obsr_model::{
    types::ProjectName,
    xml::{self, ApiStatus, KeyInfo, ProjectMeta, status::StatusItem},
};
use signing::{Call, FakeProjectKeys};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const UPSTREAM_KEYINFO: &str =
    include_str!("../../obsr-model/tests/data/upstream/samples/keyinfo.xml");
const UPSTREAM_EMPTY: &str =
    include_str!("../../obsr-model/tests/data/upstream/samples/keyinfo-empty.xml");
const GLOBAL_ARMOR: &str = concat!(
    "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
    "Z2xvYmFs\n",
    "-----END PGP PUBLIC KEY BLOCK-----\n",
);
const MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const ENFORCED_KEY_REQUIRED: &str = "must have a key for signing in this or upper project";

fn project(name: &str) -> ProjectName {
    name.parse().expect("valid fixture project name")
}

fn opening_attributes<'a>(doc: &'a str, tag: &str) -> &'a str {
    let (_, opening) = doc.split_once(tag).expect("expected key info element");
    opening.split_once('>').expect("end of opening tag").0
}

fn sample_key() -> ProjectKey {
    let start = UPSTREAM_KEYINFO
        .find("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        .expect("upstream armored key");
    let (armored, _) = UPSTREAM_KEYINFO[start..]
        .split_once("</pubkey>")
        .expect("end of upstream armored key");
    ProjectKey {
        owner: KeyOwner::Project(project("home:tom")),
        armored: armored.to_owned(),
        info: PublicKeyInfo {
            algo: "RSA".to_owned(),
            keysize: 2048,
            keyid: "CFAA8E084A26FAFA".to_owned(),
            fingerprint: "5C29 F588 F5B8 C2C4 6069 FF08 CFAA 8E08 4A26 FAFA".to_owned(),
            userid: "home:tom OBS Project <home:tom@private>".to_owned(),
            expires: Some(1_741_880_605),
        },
    }
}

async fn fixture() -> (SourceApi, Arc<FakeProjectKeys>) {
    fixture_with_keys(FakeProjectKeys::new(sample_key())).await
}

async fn fixture_with_keys(keys: FakeProjectKeys) -> (SourceApi, Arc<FakeProjectKeys>) {
    let keys = Arc::new(keys);
    let api = SourceApi::configured(None, |api, _| api.with_signing_keys(keys.clone())).await;
    (api, keys)
}

async fn put_project_meta(api: &SourceApi, name: &str, options: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{name}/_meta"),
        Some(ADMIN),
        format!("<project>{options}</project>"),
    )
    .await
    .assert_ok();
}

async fn enforce_project_keys(api: &SourceApi) {
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><enforce_project_keys>on</enforce_project_keys></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);
}

fn take_key_writes(keys: &FakeProjectKeys) -> Vec<Call> {
    let mut calls = keys.take_calls();
    calls.retain(|call| !matches!(call, Call::Lookup(_)));
    calls
}

fn expect_error(response: &TestResponse, status: StatusCode, code: &str, summary: &str) {
    response.assert_error(status, code);
    let status: ApiStatus = xml::from_str(response.text()).expect("OBS error status");
    assert_eq!(
        status.items,
        [StatusItem::Summary(summary.to_owned())],
        "{}",
        response.text()
    );
}

fn expect_success(response: &TestResponse) {
    response.assert_api_xml(StatusCode::OK, "status.rng");
    assert_eq!(response.text(), "<status code=\"ok\" />\n");
}

fn keyinfo(response: &TestResponse) -> KeyInfo {
    response.assert_api_wire_xml(StatusCode::OK);
    xml::from_str_strict(response.text()).expect("key info must round-trip without losing fields")
}

#[tokio::test]
async fn reads_own_ancestor_global_and_missing_signing_keys() {
    let (api, keys) = fixture().await;
    for name in ["home:tom", "home:tom:child", "Plain"] {
        put_project_meta(&api, name, "").await;
    }
    let own = sample_key();
    keys.insert(own.clone());

    let pubkey = api
        .call(
            Method::GET,
            "/source/home:tom/_pubkey?unrelated=ignored",
            Some(BOB),
            "",
        )
        .await;
    pubkey.assert_status(StatusCode::OK);
    assert_eq!(pubkey.headers[header::CONTENT_TYPE], "text/plain");
    assert_eq!(pubkey.body.as_ref(), own.armored.as_bytes());
    assert_eq!(keys.take_calls(), [Call::Lookup(project("home:tom"))]);

    let expected: KeyInfo = xml::from_str(UPSTREAM_KEYINFO).expect("upstream key info");
    for requested in ["home:tom", "home:tom:child"] {
        let response = api
            .call(
                Method::GET,
                &format!("/source/{requested}/_keyinfo?rev=older&rev=old&days=invalid"),
                Some(BOB),
                "",
            )
            .await;
        assert_eq!(keyinfo(&response), expected, "{requested}");
        for element in ["<keyinfo", "<pubkey"] {
            assert_eq!(
                opening_attributes(response.text(), element),
                opening_attributes(UPSTREAM_KEYINFO, element),
                "{requested}: {element} attributes and order"
            );
        }
    }

    for name in ["home:tom:child", "Plain"] {
        let response = api
            .call(
                Method::GET,
                &format!("/source/{name}/_pubkey"),
                Some(BOB),
                "",
            )
            .await;
        expect_error(
            &response,
            StatusCode::NOT_FOUND,
            "not_found",
            &format!("{name}: no pubkey available"),
        );
    }
    let empty = api
        .call(Method::GET, "/source/Plain/_keyinfo", Some(BOB), "")
        .await;
    assert_eq!(
        keyinfo(&empty),
        xml::from_str::<KeyInfo>(UPSTREAM_EMPTY).expect("upstream empty key info")
    );
    assert_eq!(empty.text().trim(), UPSTREAM_EMPTY.trim());

    let mut global = own;
    global.owner = KeyOwner::Global;
    global.armored = GLOBAL_ARMOR.to_owned();
    global.info.expires = None;
    keys.insert(global);
    let response = api
        .call(Method::GET, "/source/Plain/_keyinfo", Some(BOB), "")
        .await;
    let mut expected_global = expected;
    expected_global.project = None;
    let public_key = expected_global.public_key.as_mut().expect("upstream key");
    public_key.expires = None;
    public_key.content = Some(GLOBAL_ARMOR.to_owned());
    assert_eq!(keyinfo(&response), expected_global);
    assert_eq!(opening_attributes(response.text(), "<keyinfo"), "");
    assert_eq!(
        opening_attributes(response.text(), "<pubkey"),
        opening_attributes(UPSTREAM_KEYINFO, "<pubkey").replace(" expires=\"1741880605\"", "")
    );
    let response = api
        .call(Method::GET, "/source/Plain/_pubkey", Some(BOB), "")
        .await;
    expect_error(
        &response,
        StatusCode::NOT_FOUND,
        "not_found",
        "Plain: no pubkey available",
    );

    keys.take_calls();
    for query in ["?rev=older", "?rev="] {
        api.call(
            Method::GET,
            &format!("/source/home:tom/_pubkey{query}"),
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    }
    assert!(
        keys.take_calls().is_empty(),
        "unsupported requests reached signing"
    );
    api.close().await;
}

#[tokio::test]
async fn requires_bearer_auth_and_conceals_hidden_projects() {
    let (api, keys) = fixture().await;
    let endpoints = [
        (
            Method::GET,
            "/source/Shadow/_pubkey",
            "not_found",
            "project 'Shadow' does not exist",
        ),
        (
            Method::GET,
            "/source/Shadow/_keyinfo",
            "not_found",
            "Project not found: Shadow",
        ),
        (
            Method::POST,
            "/source/Shadow?cmd=createkey",
            "unknown_project",
            "Project not found: Shadow",
        ),
        (
            Method::POST,
            "/source/Shadow?cmd=extendkey&days=invalid",
            "unknown_project",
            "Project not found: Shadow",
        ),
        (
            Method::DELETE,
            "/source/Shadow/_pubkey",
            "unknown_project",
            "Project not found: Shadow",
        ),
    ];
    let mut missing = Vec::with_capacity(endpoints.len());
    for (method, uri, code, summary) in &endpoints {
        let response = api.call(method.clone(), uri, Some(BOB), "").await;
        expect_error(&response, StatusCode::NOT_FOUND, code, summary);
        missing.push(response.body);
    }

    put_project_meta(&api, "Shadow", "<access><disable/></access>").await;
    keys.insert(ProjectKey {
        owner: KeyOwner::Project(project("Shadow")),
        ..sample_key()
    });
    for ((method, uri, code, summary), missing) in endpoints.into_iter().zip(missing) {
        let response = api.call(method.clone(), uri, None, "").await;
        response.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            response.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("Bearer challenge")
                .starts_with("Bearer "),
            "{uri}",
        );

        let response = api.call(method, uri, Some(BOB), "").await;
        expect_error(&response, StatusCode::NOT_FOUND, code, summary);
        assert_eq!(response.body, missing, "{uri} discloses project existence");
    }
    assert!(
        keys.take_calls().is_empty(),
        "invisible requests reached signing"
    );
    api.close().await;
}

#[tokio::test]
async fn deletes_keys_for_upper_project_maintainers_and_admins() {
    const CHILD_PUBKEY: &str = "/source/Factory:Rolling/_pubkey";
    const PARENT_PUBKEY: &str = "/source/Factory/_pubkey";

    let (api, keys) = fixture().await;
    for token in [ALICE, BOB] {
        api.call(Method::GET, "/source", Some(token), "")
            .await
            .assert_status(StatusCode::OK);
    }
    put_project_meta(
        &api,
        "Factory",
        r#"<person userid="bob" role="maintainer"/>"#,
    )
    .await;
    put_project_meta(
        &api,
        "Factory:Rolling",
        &format!("{MAINTAINER}<lock><enable/></lock>"),
    )
    .await;
    for name in ["Factory", "Factory:Rolling"] {
        keys.insert(ProjectKey {
            owner: KeyOwner::Project(project(name)),
            ..sample_key()
        });
    }
    keys.insert(ProjectKey {
        owner: KeyOwner::Global,
        armored: GLOBAL_ARMOR.to_owned(),
        ..sample_key()
    });

    let denied = api
        .call(Method::DELETE, CHILD_PUBKEY, Some(ALICE), "")
        .await;
    expect_error(
        &denied,
        StatusCode::FORBIDDEN,
        "delete_project_pubkey_no_permission",
        "No permission to delete public key for project 'Factory:Rolling'. Either maintainer permissions by upper project or admin permissions is needed.",
    );
    assert!(
        keys.take_calls().is_empty(),
        "denied deletion reached signing"
    );
    api.call(Method::GET, CHILD_PUBKEY, Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);

    for (name, uri, query, token, expected_owner) in [
        (
            "Factory:Rolling",
            CHILD_PUBKEY,
            "?comment=retire%20old%20key&meta=1",
            BOB,
            Some(project("Factory")),
        ),
        ("Factory", PARENT_PUBKEY, "", ADMIN, None),
    ] {
        let deleted = api
            .call(Method::DELETE, &format!("{uri}{query}"), Some(token), "")
            .await;
        expect_success(&deleted);
        assert_eq!(take_key_writes(&keys), [Call::DeleteKey(project(name))]);

        let pubkey = api.call(Method::GET, uri, Some(BOB), "").await;
        expect_error(
            &pubkey,
            StatusCode::NOT_FOUND,
            "not_found",
            &format!("{name}: no pubkey available"),
        );
        let response = api
            .call(
                Method::GET,
                &format!("/source/{name}/_keyinfo"),
                Some(BOB),
                "",
            )
            .await;
        let info = keyinfo(&response);
        assert_eq!(info.project, expected_owner, "{name}");
        let fallback = info.public_key.expect("fallback public key");
        if expected_owner.is_none() {
            assert_eq!(fallback.content.as_deref(), Some(GLOBAL_ARMOR), "{name}");
        }
    }

    let repeated = api
        .call(Method::DELETE, PARENT_PUBKEY, Some(ADMIN), "")
        .await;
    expect_success(&repeated);
    assert_eq!(
        take_key_writes(&keys),
        [Call::DeleteKey(project("Factory"))]
    );

    let mut tx = api.db().pool().begin().await.expect("begin suspension");
    let bob = PgUsers
        .get_by_login(&mut tx, &"bob".parse().expect("valid login"))
        .await
        .expect("load Bob")
        .expect("Bob was provisioned by authentication");
    PgUsers
        .set_suspended(&mut tx, bob.id, Suspension::Suspend)
        .await
        .expect("suspend Bob");
    tx.commit().await.expect("commit suspension");
    api.call(Method::DELETE, CHILD_PUBKEY, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "inactive_user");
    assert!(
        keys.take_calls().is_empty(),
        "inactive user reached signing"
    );
    api.close().await;
}

#[tokio::test]
async fn enforced_deletion_requires_a_key_above_the_target_project() {
    const LEAF_PUBKEY: &str = "/source/Factory:Rolling:Leaf/_pubkey";

    let (api, keys) = fixture().await;
    for name in ["Factory", "Factory:Rolling", "Factory:Rolling:Leaf"] {
        put_project_meta(&api, name, "").await;
    }
    keys.insert(ProjectKey {
        owner: KeyOwner::Project(project("Factory:Rolling:Leaf")),
        ..sample_key()
    });
    keys.insert(ProjectKey {
        owner: KeyOwner::Global,
        ..sample_key()
    });
    enforce_project_keys(&api).await;

    let global_only_parent = api.call(Method::DELETE, LEAF_PUBKEY, Some(ADMIN), "").await;
    expect_error(
        &global_only_parent,
        StatusCode::BAD_REQUEST,
        "400",
        ENFORCED_KEY_REQUIRED,
    );

    keys.insert(ProjectKey {
        owner: KeyOwner::Project(project("Factory")),
        ..sample_key()
    });
    let top_level = api
        .call(Method::DELETE, "/source/Factory/_pubkey", Some(ADMIN), "")
        .await;
    expect_error(
        &top_level,
        StatusCode::BAD_REQUEST,
        "400",
        ENFORCED_KEY_REQUIRED,
    );
    assert!(
        take_key_writes(&keys).is_empty(),
        "enforcement failure reached a signer write"
    );

    let inherited = api.call(Method::DELETE, LEAF_PUBKEY, Some(ADMIN), "").await;
    expect_success(&inherited);
    assert_eq!(
        take_key_writes(&keys),
        [Call::DeleteKey(project("Factory:Rolling:Leaf"))]
    );
    api.close().await;
}

#[tokio::test]
async fn lookup_only_signing_rejects_deletion_without_removing_the_key() {
    const PUBKEY: &str = "/source/home:tom/_pubkey";

    let (api, keys) = fixture_with_keys(FakeProjectKeys::new(sample_key()).lookup_only()).await;
    put_project_meta(&api, "home:tom", "").await;
    keys.insert(sample_key());

    api.call(Method::DELETE, PUBKEY, Some(ADMIN), "")
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    api.call(Method::GET, PUBKEY, Some(ADMIN), "")
        .await
        .assert_status(StatusCode::OK);
    api.close().await;
}

#[tokio::test]
async fn only_authorized_users_can_create_and_extend_on_unlocked_projects() {
    let (api, keys) = fixture().await;
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    put_project_meta(&api, "Example", MAINTAINER).await;
    put_project_meta(
        &api,
        "Locked",
        &format!("{MAINTAINER}<lock><enable/></lock>"),
    )
    .await;

    for command in ["createkey", "extendkey"] {
        for (project, token) in [("Example", BOB), ("Locked", ALICE), ("Locked", ADMIN)] {
            let response = api
                .call(
                    Method::POST,
                    &format!("/source/{project}?cmd={command}&days=invalid"),
                    Some(token),
                    "",
                )
                .await;
            expect_error(
                &response,
                StatusCode::FORBIDDEN,
                "cmd_execution_no_permission",
                &format!("no permission to execute command '{command}'"),
            );
        }
    }
    assert!(
        keys.take_calls().is_empty(),
        "denied commands reached signing"
    );

    for token in [ALICE, ADMIN] {
        expect_success(
            &api.call(
                Method::POST,
                "/source/Example?cmd=createkey&days=invalid&comment=rotate",
                Some(token),
                "",
            )
            .await,
        );
        expect_success(
            &api.call(
                Method::POST,
                "/source/Example?cmd=extendkey&days=42&comment=renew",
                Some(token),
                "",
            )
            .await,
        );
        assert_eq!(
            keys.take_calls(),
            [
                Call::CreateKey(project("Example"), None),
                Call::ExtendKey(project("Example"), Some(42)),
            ],
            "{token}",
        );
    }
    api.close().await;
}

#[tokio::test]
async fn extend_checks_days_and_requires_a_project_owned_key() {
    let (api, keys) = fixture().await;
    for name in ["home:tom", "home:tom:child"] {
        put_project_meta(&api, name, "").await;
    }
    keys.insert(sample_key());

    let response = api
        .call(
            Method::POST,
            "/source/home:tom:child?cmd=extendkey",
            Some(ADMIN),
            "",
        )
        .await;
    expect_error(
        &response,
        StatusCode::BAD_REQUEST,
        "400",
        "project does not have a key",
    );
    assert_eq!(
        keys.take_calls(),
        [Call::ExtendKey(project("home:tom:child"), None)]
    );

    for (query, days) in [
        ("", None),
        ("&days=0", None),
        ("&days=00001", Some(1)),
        ("&days=99999", Some(99_999)),
    ] {
        let response = api
            .call(
                Method::POST,
                &format!("/source/home:tom?cmd=extendkey{query}"),
                Some(ADMIN),
                "",
            )
            .await;
        expect_success(&response);
        assert_eq!(
            keys.take_calls(),
            [Call::ExtendKey(project("home:tom"), days)]
        );
    }

    for (value, summary) in [
        ("", "number is empty"),
        ("forever", "not a number: 'forever'"),
        ("-1", "not a number: '-1'"),
        ("100000", "too far in the future"),
        ("99999999999999999999", "too far in the future"),
    ] {
        let response = api
            .call(
                Method::POST,
                &format!("/source/home:tom?cmd=extendkey&days={value}"),
                Some(ADMIN),
                "",
            )
            .await;
        expect_error(&response, StatusCode::BAD_REQUEST, "400", summary);
    }
    assert!(
        keys.take_calls().is_empty(),
        "invalid lifetime reached signing"
    );
    api.close().await;
}

#[tokio::test]
async fn maps_signing_failures_to_xml_statuses() {
    let (api, keys) = fixture().await;
    put_project_meta(&api, "Example", "").await;
    let cases = [
        (
            SigningError::NotFound,
            StatusCode::NOT_FOUND,
            "unknown_project",
            "Project not found: Example",
        ),
        (
            SigningError::InvalidArgument,
            StatusCode::BAD_REQUEST,
            "400",
            "invalid signing key parameters",
        ),
        (
            SigningError::Conflict,
            StatusCode::CONFLICT,
            "signing_key_conflict",
            "signing key conflict",
        ),
        (
            SigningError::InvalidCertificate,
            StatusCode::INTERNAL_SERVER_ERROR,
            "uncaught_exception",
            "Internal server error",
        ),
    ];
    for (error, status, code, summary) in cases {
        keys.fail_next(error);
        let response = api
            .call(
                Method::POST,
                "/source/Example?cmd=createkey",
                Some(ADMIN),
                "",
            )
            .await;
        expect_error(&response, status, code, summary);
    }

    for error in [
        SigningError::NotConfigured,
        SigningError::Unavailable,
        SigningError::Connection(sqlx::Error::PoolClosed),
        SigningError::PermissionDenied,
    ] {
        keys.fail_next(error);
        api.call(
            Method::POST,
            "/source/Example?cmd=extendkey",
            Some(ADMIN),
            "",
        )
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    }

    for (suffix, error) in [
        (
            "_pubkey",
            SigningError::Lookup(SigningKeyError::InvalidFingerprint),
        ),
        (
            "_keyinfo",
            SigningError::ProjectLookup(ProjectError::InvalidMetadata),
        ),
    ] {
        keys.fail_next(error);
        let response = api
            .call(
                Method::GET,
                &format!("/source/Example/{suffix}"),
                Some(ADMIN),
                "",
            )
            .await;
        expect_error(
            &response,
            StatusCode::INTERNAL_SERVER_ERROR,
            "uncaught_exception",
            "Internal server error",
        );
    }

    for (error, status, code, summary) in [
        (
            SigningError::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
            "Signing service unavailable",
        ),
        (
            SigningError::NotFound,
            StatusCode::NOT_FOUND,
            "unknown_project",
            "Project not found: Example",
        ),
    ] {
        keys.fail_next(error);
        let response = api
            .call(Method::DELETE, "/source/Example/_pubkey", Some(ADMIN), "")
            .await;
        expect_error(&response, status, code, summary);
    }
    api.close().await;
}

#[tokio::test]
async fn absent_signing_facade_returns_service_unavailable() {
    let api = SourceApi::start().await;
    put_project_meta(&api, "Example", "").await;
    for (method, uri) in [
        (Method::GET, "/source/Example/_pubkey"),
        (Method::GET, "/source/Example/_keyinfo"),
        (Method::DELETE, "/source/Example/_pubkey"),
        (Method::POST, "/source/Example?cmd=createkey"),
        (Method::POST, "/source/Example?cmd=extendkey"),
    ] {
        api.call(method, uri, Some(ADMIN), "").await.assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    }
    enforce_project_keys(&api).await;
    api.call(Method::DELETE, "/source/Example/_pubkey", Some(ADMIN), "")
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    api.close().await;
}

#[tokio::test]
async fn project_meta_updates_backfill_only_after_enforcement_and_never_rotate() {
    let (api, keys) = fixture().await;
    put_project_meta(&api, "Existing", "<title>Original</title>").await;
    put_project_meta(&api, "Existing", "<title>Enforcement off</title>").await;
    assert!(
        keys.take_calls().is_empty(),
        "signing ran with enforcement off"
    );

    enforce_project_keys(&api).await;
    put_project_meta(&api, "Existing", "<title>Backfilled</title>").await;
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("Existing"), None)]
    );
    put_project_meta(&api, "Existing", "<title>Updated again</title>").await;
    assert!(
        take_key_writes(&keys).is_empty(),
        "existing key was changed"
    );
    api.close().await;
}

#[tokio::test]
async fn project_meta_creates_keys_when_neither_the_project_nor_an_ancestor_has_one() {
    let (api, keys) = fixture().await;
    enforce_project_keys(&api).await;
    put_project_meta(&api, "A", "").await;
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("A"), None)]
    );
    api.call(Method::GET, "/source/A/_pubkey", Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);

    put_project_meta(&api, "A:Child", "").await;
    let inherited = api
        .call(Method::GET, "/source/A:Child/_keyinfo", Some(BOB), "")
        .await;
    assert_eq!(keyinfo(&inherited).project, Some(project("A")));
    assert!(
        take_key_writes(&keys).is_empty(),
        "inherited key was replaced"
    );

    keys.insert(ProjectKey {
        owner: KeyOwner::Global,
        ..sample_key()
    });
    put_project_meta(&api, "GlobalFallback", "").await;
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("GlobalFallback"), None)]
    );

    api.call(
        Method::PUT,
        "/source/home:alice/_meta",
        Some(ALICE),
        "<project><title>Alice's home</title></project>",
    )
    .await
    .assert_ok();
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("home:alice"), None)]
    );
    api.close().await;
}

#[tokio::test]
async fn lookup_only_signing_rejects_missing_keys_without_writing_project_metadata() {
    const META: &str = "/source/Missing/_meta";
    const BODY: &str = "<project><title>Missing signing key</title></project>";

    let (api, keys) = fixture_with_keys(FakeProjectKeys::new(sample_key()).lookup_only()).await;
    put_project_meta(&api, "A", "").await;
    enforce_project_keys(&api).await;

    api.call(Method::PUT, META, Some(BOB), BODY)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_project_no_permission");
    api.call(Method::PUT, META, Some(ADMIN), "<project><title></project>")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    assert!(
        keys.take_calls().is_empty(),
        "forbidden or malformed metadata reached signing"
    );

    api.call(Method::PUT, META, Some(ADMIN), BODY)
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    api.call(Method::GET, META, Some(ADMIN), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert!(
        take_key_writes(&keys).is_empty(),
        "lookup-only signer was asked to write"
    );

    keys.insert(ProjectKey {
        owner: KeyOwner::Project(project("A")),
        ..sample_key()
    });
    put_project_meta(&api, "A:Child", "").await;
    let inherited = api
        .call(Method::GET, "/source/A:Child/_keyinfo", Some(BOB), "")
        .await;
    assert_eq!(keyinfo(&inherited).project, Some(project("A")));
    assert!(
        take_key_writes(&keys).is_empty(),
        "inherited key was replaced"
    );
    api.close().await;
}

#[tokio::test]
async fn failed_key_creation_leaves_committed_metadata_and_a_retry_backfills() {
    const META: &str = "/source/Retry/_meta";
    const TITLE: &str = "Committed before key creation";
    const BODY: &str = "<project><title>Committed before key creation</title></project>";

    let (api, keys) = fixture().await;
    enforce_project_keys(&api).await;
    keys.fail_create(SigningError::Unavailable);

    api.call(Method::PUT, META, Some(ADMIN), BODY)
        .await
        .assert_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        );
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("Retry"), None)]
    );

    let stored = api.call(Method::GET, META, Some(ADMIN), "").await;
    stored.assert_status(StatusCode::OK);
    let stored: ProjectMeta = xml::from_str(stored.text()).expect("persisted project metadata");
    assert_eq!(stored.title.as_deref(), Some(TITLE));

    api.call(Method::PUT, META, Some(ADMIN), BODY)
        .await
        .assert_ok();
    assert_eq!(
        take_key_writes(&keys),
        [Call::CreateKey(project("Retry"), None)]
    );
    api.call(Method::GET, "/source/Retry/_pubkey", Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);
    api.close().await;
}

#[tokio::test]
async fn maps_key_creation_errors_from_project_meta_put() {
    let (api, keys) = fixture().await;
    enforce_project_keys(&api).await;

    for (name, error, status, code) in [
        (
            "Conflict",
            SigningError::Conflict,
            StatusCode::CONFLICT,
            "signing_key_conflict",
        ),
        (
            "Denied",
            SigningError::PermissionDenied,
            StatusCode::SERVICE_UNAVAILABLE,
            "signing_service_unavailable",
        ),
        (
            "NotFound",
            SigningError::NotFound,
            StatusCode::NOT_FOUND,
            "unknown_project",
        ),
    ] {
        keys.fail_create(error);
        api.call(
            Method::PUT,
            &format!("/source/{name}/_meta"),
            Some(ADMIN),
            "<project/>",
        )
        .await
        .assert_error(status, code);
        assert_eq!(
            take_key_writes(&keys),
            [Call::CreateKey(project(name), None)]
        );
    }
    api.close().await;
}
