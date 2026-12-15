use obsr_model::xml::{
    Directory,
    attribute::{Definition, Namespace},
    directory::DirectoryItem,
};

use super::{
    ADMIN, ALICE, BOB, Method, SourceApi, StatusCode, define, get, identify, rejected,
    setup_catalog, write, xml,
};

async fn directory(api: &SourceApi, path: &str) -> Directory {
    let response = get(api, path).await;
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    xml::from_str_strict(response.text()).expect("attribute directory")
}

fn assert_entries(directory: &Directory, expected: &[&str]) {
    let mut names: Vec<_> = directory
        .items
        .iter()
        .map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref().expect("entry name"),
            other => panic!("unexpected catalog entry: {other:?}"),
        })
        .collect();
    names.sort_unstable();
    assert_eq!(
        directory.count,
        Some(u32::try_from(expected.len()).expect("small fixture"))
    );
    assert_eq!(names, expected);
}

#[tokio::test]
async fn catalog_validates_names_roots_defaults_and_rule_references() {
    let api = SourceApi::start().await;
    identify(&api).await;
    setup_catalog(&api).await;
    assert_entries(&directory(&api, "/attribute").await, &["Catalog"]);
    assert_entries(&directory(&api, "/attribute/Catalog").await, &[]);
    for (path, body) in [
        (
            "/attribute/Catalog/_meta",
            r#"<definition name="Catalog" namespace="Catalog"/>"#,
        ),
        ("/attribute/Catalog/_meta", r#"<namespace name="Other"/>"#),
        (
            "/attribute/Catalog/_meta",
            r#"<namespace name="Catalog"><modifiable_by role="maintainer"/></namespace>"#,
        ),
        (
            "/attribute/Catalog/_meta",
            r#"<namespace name="Catalog"><modifiable_by/></namespace>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<namespace name="Probe"/>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Other" name="Probe"/>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Catalog" name="Other"/>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Catalog" name="Probe"><default><value>two</value></default><allowed><value>one</value></allowed></definition>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Catalog" name="Probe"><count>0</count><default><value>one</value></default></definition>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Catalog" name="Probe"><modifiable_by role="no-such-role"/></definition>"#,
        ),
        (
            "/attribute/Catalog/Bad%3AName/_meta",
            r#"<definition namespace="Catalog" name="Bad:Name"/>"#,
        ),
    ] {
        let response = api.call(Method::PUT, path, Some(ADMIN), body).await;
        rejected(&response, StatusCode::BAD_REQUEST);
    }
    for (path, body) in [
        (
            "/attribute/Catalog/_meta",
            r#"<namespace name="Catalog"><modifiable_by user="no-such-user"/></namespace>"#,
        ),
        (
            "/attribute/Catalog/Probe/_meta",
            r#"<definition namespace="Catalog" name="Probe"><modifiable_by group="no-such-group"/></definition>"#,
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), body)
            .await
            .assert_error(StatusCode::NOT_FOUND, "not_found");
    }
    let namespace = get(&api, "/attribute/Catalog/_meta").await;
    namespace.assert_api_xml(StatusCode::OK, "attribute_namespace_meta.xsd");
    let namespace: Namespace = xml::from_str_strict(namespace.text()).expect("namespace metadata");
    assert_eq!(namespace.name, "Catalog");
    assert!(namespace.modifiable_by.is_empty(), "{namespace:?}");
    assert_entries(&directory(&api, "/attribute/Catalog").await, &[]);

    define(&api, "Probe", "<count>0</count>").await;
    assert_entries(&directory(&api, "/attribute/Catalog").await, &["Probe"]);
    let probe = get(&api, "/attribute/Catalog/Probe/_meta").await;
    probe.assert_api_xml(StatusCode::OK, "attrib_type.rng");
    let probe: Definition = xml::from_str_strict(probe.text()).expect("Probe definition");
    assert_eq!(probe.count, Some(0));
    write(
        &api,
        Method::DELETE,
        "/attribute/Catalog/Probe/_meta",
        ADMIN,
        "",
    )
    .await;
    get(&api, "/attribute/Catalog/Probe/_meta")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_attribute");
    write(&api, Method::DELETE, "/attribute/Catalog/Probe", ADMIN, "").await;
    write(&api, Method::DELETE, "/attribute/Catalog/_meta", ADMIN, "").await;
    get(&api, "/attribute/Catalog")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    api.close().await;
}

#[tokio::test]
async fn catalog_permissions_use_existing_rules_and_follow_namespace_revocation() {
    let api = SourceApi::start().await;
    identify(&api).await;
    let namespace_uri = "/attribute/Catalog/_meta";
    let type_uri = "/attribute/Catalog/Probe/_meta";
    let group_namespace =
        r#"<namespace name="Catalog"><modifiable_by group="release_team"/></namespace>"#;
    let bob_rule =
        r#"<definition namespace="Catalog" name="Probe"><modifiable_by user="bob"/></definition>"#;
    let alice_rule = r#"<definition namespace="Catalog" name="Probe"><modifiable_by user="alice"/></definition>"#;

    rejected(
        &api.call(Method::PUT, namespace_uri, Some(ALICE), group_namespace)
            .await,
        StatusCode::FORBIDDEN,
    );
    write(&api, Method::POST, namespace_uri, ADMIN, group_namespace).await;
    rejected(
        &api.call(Method::DELETE, "/attribute/Catalog", Some(ALICE), "")
            .await,
        StatusCode::FORBIDDEN,
    );
    api.call(Method::PUT, type_uri, Some(BOB), bob_rule)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_type_not_authorized");
    write(&api, Method::PUT, type_uri, ALICE, bob_rule).await;
    write(&api, Method::POST, type_uri, BOB, alice_rule).await;
    api.call(Method::POST, type_uri, Some(BOB), bob_rule)
        .await
        .assert_error(StatusCode::FORBIDDEN, "update_attrib_type_not_authorized");
    api.call(Method::DELETE, type_uri, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "delete_attrib_type_not_authorized");
    define(&api, "NamespaceOnly", "<count>0</count>").await;
    define(
        &api,
        "GroupOwned",
        r#"<modifiable_by group="release_team"/>"#,
    )
    .await;
    setup_catalog(&api).await;
    rejected(
        &api.call(
            Method::DELETE,
            "/attribute/Catalog/NamespaceOnly",
            Some(ALICE),
            "",
        )
        .await,
        StatusCode::FORBIDDEN,
    );
    write(&api, Method::DELETE, "/attribute/Catalog/Probe", ALICE, "").await;
    write(
        &api,
        Method::DELETE,
        "/attribute/Catalog/GroupOwned",
        ALICE,
        "",
    )
    .await;
    assert_entries(
        &directory(&api, "/attribute/Catalog").await,
        &["NamespaceOnly"],
    );
    api.close().await;
}
