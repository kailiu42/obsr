use super::{
    ADMIN, ALICE, BOB, Method, PACKAGE, PACKAGE_ATTRIBUTES, PACKAGE_META, SourceApi, StatusCode,
    current, define, get, history, identify, parse_attributes, setup_catalog, sources, write,
};

const TEXT: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>original</value></attribute></attributes>"#;
const NAMED: &str = "/source/home:alice:attrs/pkg/_attribute/Catalog:Text";
const BOB_MAINTAINER: &str = r#"<package><person userid="bob" role="maintainer"/></package>"#;

#[tokio::test]
async fn authentication_and_visibility_apply_before_exposing_instances_or_revisions() {
    const PROJECT: &str = "/source/Shadow/_attribute/Catalog:Text";
    const PKG: &str = "/source/Shadow/pkg/_attribute/Catalog:Text";
    const BINARY: &str = "/source/Shadow/pkg/bin/_attribute/Catalog:Text?rev=1";
    let api = SourceApi::start().await;
    for (method, path) in [
        (Method::GET, "/attribute"),
        (Method::PUT, "/attribute/Catalog/_meta"),
        (Method::POST, "/attribute/Catalog/Text/_meta"),
        (Method::DELETE, "/attribute/Catalog/Text"),
        (Method::GET, PROJECT),
        (Method::GET, BINARY),
        (Method::POST, PKG),
        (Method::DELETE, PKG),
    ] {
        api.call(method, path, None, "")
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    }
    identify(&api).await;
    setup_catalog(&api).await;
    define(&api, "Text", r#"<modifiable_by user="bob"/>"#).await;
    let operations = [
        (Method::GET, PROJECT, ""),
        (Method::GET, PKG, ""),
        (Method::GET, BINARY, ""),
        (Method::POST, PKG, TEXT),
        (Method::DELETE, PKG, ""),
    ];
    let mut missing = Vec::with_capacity(operations.len());
    for (method, path, body) in &operations {
        let response = api.call(method.clone(), path, Some(BOB), *body).await;
        response.assert_error(StatusCode::NOT_FOUND, "unknown_project");
        missing.push(response.body);
    }
    write(
        &api,
        Method::PUT,
        "/source/Shadow/_meta",
        ADMIN,
        "<project><access><disable/></access></project>",
    )
    .await;
    write(
        &api,
        Method::PUT,
        "/source/Shadow/pkg/_meta",
        ADMIN,
        "<package/>",
    )
    .await;
    write(&api, Method::POST, PROJECT, ADMIN, TEXT).await;
    write(&api, Method::POST, PKG, ADMIN, TEXT).await;
    for ((method, path, body), absent) in operations.into_iter().zip(missing) {
        let response = api.call(method, path, Some(BOB), body).await;
        response.assert_error(StatusCode::NOT_FOUND, "unknown_project");
        assert_eq!(response.body, absent, "{path} leaks a hidden project");
    }
    api.close().await;
}

#[tokio::test]
async fn explicit_user_group_and_role_rules_differ_between_post_and_delete() {
    const GROUP: &str = "/source/Public/_attribute/Catalog:Text";
    const ROLE: &str = "/source/home:alice:attrs/pkg/_attribute/Catalog:Role";
    const COMPOSITE: &str = "/source/home:alice:attrs/pkg/_attribute/Catalog:Composite";
    const ROLE_BODY: &str =
        r#"<attributes><attribute namespace="Catalog" name="Role"/></attributes>"#;
    const COMPOSITE_BODY: &str =
        r#"<attributes><attribute namespace="Catalog" name="Composite"/></attributes>"#;
    let api = SourceApi::start().await;
    sources(
        &api,
        r#"<package><person userid="bob" role="reader"/></package>"#,
    )
    .await;
    write(
        &api,
        Method::PUT,
        "/source/Public/_meta",
        ADMIN,
        "<project/>",
    )
    .await;
    setup_catalog(&api).await;
    define(&api, "Text", r#"<modifiable_by group="release_team"/>"#).await;
    define(&api, "Role", r#"<modifiable_by role="reader"/>"#).await;
    define(
        &api,
        "Composite",
        concat!(
            r#"<modifiable_by user="bob" group="release_team" role="reader"/>"#,
            r#"<modifiable_by user="alice" group="release_team" role="maintainer"/>"#,
        ),
    )
    .await;

    write(&api, Method::POST, GROUP, ALICE, TEXT).await;
    api.call(Method::POST, GROUP, Some(BOB), TEXT)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    write(&api, Method::DELETE, GROUP, ALICE, "").await;
    write(&api, Method::POST, ROLE, BOB, ROLE_BODY).await;
    write(&api, Method::DELETE, ROLE, BOB, "").await;
    api.call(Method::POST, ROLE, Some(ALICE), ROLE_BODY)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");

    // Bob satisfies user and role, but not group. POST requires any component;
    // DELETE requires every component of at least one complete rule.
    write(&api, Method::POST, COMPOSITE, BOB, COMPOSITE_BODY).await;
    let before = history(&api, PACKAGE).await;
    api.call(Method::DELETE, COMPOSITE, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "change_attribute_no_permission");
    assert_eq!(
        current(&api, COMPOSITE).await,
        parse_attributes(COMPOSITE_BODY)
    );
    assert_eq!(history(&api, PACKAGE).await, before);
    write(&api, Method::DELETE, COMPOSITE, ALICE, "").await;
    write(&api, Method::POST, COMPOSITE, ADMIN, COMPOSITE_BODY).await;
    write(&api, Method::DELETE, COMPOSITE, ADMIN, "").await;

    // Change the same type from IdP-group access to a user grant. Neither a
    // previously successful bearer nor inherited container maintenance overrides it.
    define(&api, "Text", r#"<modifiable_by user="bob"/>"#).await;
    api.call(Method::POST, NAMED, Some(ALICE), TEXT)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    write(&api, Method::POST, NAMED, BOB, TEXT).await;
    write(&api, Method::DELETE, NAMED, BOB, "").await;
    api.close().await;
}

#[tokio::test]
async fn unprivileged_batch_cannot_change_one_item_and_role_revocation_closes_fallback() {
    const MIXED: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>replaced</value></attribute><attribute namespace="Catalog" name="Restricted"><value>replaced</value></attribute></attributes>"#;
    let api = SourceApi::start().await;
    sources(&api, BOB_MAINTAINER).await;
    setup_catalog(&api).await;
    define(&api, "Text", "").await;
    define(&api, "Restricted", r#"<modifiable_by user="alice"/>"#).await;
    write(&api, Method::POST, NAMED, BOB, TEXT).await;
    let before = history(&api, PACKAGE).await;
    api.call(Method::POST, PACKAGE_ATTRIBUTES, Some(BOB), MIXED)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    assert_eq!(
        current(&api, PACKAGE_ATTRIBUTES).await,
        parse_attributes(TEXT)
    );
    assert_eq!(history(&api, PACKAGE).await, before);

    write(&api, Method::PUT, PACKAGE_META, ADMIN, "<package/>").await;
    let after_revocation = history(&api, PACKAGE).await;
    api.call(Method::POST, NAMED, Some(BOB), TEXT)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_attrib_not_authorized");
    api.call(Method::DELETE, NAMED, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "change_attribute_no_permission");
    assert_eq!(current(&api, NAMED).await, parse_attributes(TEXT));
    assert_eq!(history(&api, PACKAGE).await, after_revocation);
    write(&api, Method::DELETE, NAMED, ALICE, "").await;
    get(&api, PACKAGE_META).await.assert_status(StatusCode::OK);
    api.close().await;
}
