#[path = "support/source.rs"]
pub mod support;

#[path = "attributes/catalog.rs"]
mod catalog;
#[path = "attributes/concurrency.rs"]
mod concurrency;
#[path = "attributes/instances.rs"]
mod instances;
#[path = "attributes/permissions.rs"]
mod permissions;

use axum::{
    body::Body,
    http::{Method, StatusCode},
};
use obsr_model::xml::{self, RevisionList, attribute::Attributes};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const PROJECT_ATTRIBUTES: &str = "/source/home:alice:attrs/_attribute";
const PACKAGE: &str = "/source/home:alice:attrs/pkg";
const PACKAGE_META: &str = "/source/home:alice:attrs/pkg/_meta";
const PACKAGE_ATTRIBUTES: &str = "/source/home:alice:attrs/pkg/_attribute";
const SOURCE_SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../obsr-compat-qa/upstream/api/compat/source-attributes.rng"
);

async fn identify(api: &SourceApi) {
    // Catalog and local-role rules resolve existing accounts and IdP group titles.
    for token in [ALICE, BOB] {
        api.call(Method::GET, "/source", Some(token), "")
            .await
            .assert_status(StatusCode::OK);
    }
}

async fn sources(api: &SourceApi, package: &'static str) {
    identify(api).await;
    write(
        api,
        Method::PUT,
        "/source/home:alice:attrs/_meta",
        ALICE,
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await;
    write(api, Method::PUT, PACKAGE_META, ALICE, package).await;
}

async fn setup_catalog(api: &SourceApi) {
    write(
        api,
        Method::PUT,
        "/attribute/Catalog/_meta",
        ADMIN,
        r#"<namespace name="Catalog"/>"#,
    )
    .await;
}

async fn define(api: &SourceApi, name: &str, constraints: &str) {
    write(
        api,
        Method::PUT,
        &format!("/attribute/Catalog/{name}/_meta"),
        ADMIN,
        format!(r#"<definition namespace="Catalog" name="{name}">{constraints}</definition>"#),
    )
    .await;
}

async fn write(api: &SourceApi, method: Method, path: &str, actor: &str, body: impl Into<Body>) {
    api.call(method, path, Some(actor), body).await.assert_ok();
}

async fn get(api: &SourceApi, path: &str) -> TestResponse {
    api.call(Method::GET, path, Some(BOB), "").await
}

async fn current(api: &SourceApi, path: &str) -> Attributes {
    let response = get(api, path).await;
    response.assert_api_xml(StatusCode::OK, SOURCE_SCHEMA);
    parse_attributes(response.text())
}

async fn snapshot(api: &SourceApi, path: &str) -> Attributes {
    let response = get(api, path).await;
    response.assert_api_wire_xml(StatusCode::OK);
    parse_attributes(response.text())
}

fn parse_attributes(body: &str) -> Attributes {
    xml::from_str_strict(body).unwrap_or_else(|error| panic!("invalid attributes: {error}\n{body}"))
}

async fn history(api: &SourceApi, owner: &str) -> RevisionList {
    let response = get(api, &format!("{owner}/_history?meta=1")).await;
    response.assert_backend_wire_xml(StatusCode::OK);
    xml::from_str(response.text()).expect("owner metadata history")
}

fn rejected(response: &TestResponse, status: StatusCode) {
    let code = response
        .headers
        .get("x-opensuse-errorcode")
        .unwrap_or_else(|| panic!("expected an OBS error receipt: {}", response.text()));
    response.assert_error(status, code.to_str().expect("HTTP error header"));
}
