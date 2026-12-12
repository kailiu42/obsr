#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use anyhow::{Context, Result};
use axum::{
    Router,
    http::{Request, header},
};
use obsr_model::xml::{self, ResultList, result::ResultEntry};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use real_builds::{Build, LOG, RESULTS, bytes, json, row};

// The XML API accepts bearer tokens rather than UI session cookies.
async fn replica(build: &Build, idp: &MockServer) -> Result<Router> {
    let issuer = format!("{}/realm/", idp.uri());
    Mock::given(method("GET"))
        .and(path("/realm/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "jwks_uri": format!("{}/jwks", idp.uri()),
            "introspection_endpoint": format!("{}/introspect", idp.uri()),
        })))
        .mount(idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true, "sub": "fixture-reader", "preferred_username": "reader",
        })))
        .mount(idp)
        .await;
    let mut config = ui_session::config();
    config.oidc.issuer = issuer.parse()?;
    config.oidc.insecure_allow_http_issuer = true;
    config.oidc.introspection = Some(serde_json::from_value(json!({
        "client_id": "parity-test", "client_secret": "fixture-secret",
    }))?);
    build.replica(&config, None)
}

#[tokio::test]
#[ignore = "等待 OBSR-27：XML _result"]
async fn xml_and_ui_report_the_same_target_and_package_statuses() -> Result<()> {
    let build = Build::start().await?;
    let idp = MockServer::start().await;
    let router = replica(&build, &idp).await?;
    let request = Request::get("/build/Factory/_result?view=status")
        .header(header::AUTHORIZATION, "Bearer reader");
    let body = bytes(&router, request).await?;
    let result: ResultList = xml::from_str(std::str::from_utf8(&body)?)?;
    let [target]: [_; 1] = result.results.try_into().expect("one XML target");
    let matrix = json(&router, RESULTS).await?;
    let targets = matrix["targets"].as_array().context("UI targets")?;
    assert_eq!(targets.len(), 1);
    let ui = &targets[0];
    assert_eq!(ui["repository"], target.repository.as_str());
    assert_eq!(ui["arch"], target.arch.as_str());
    assert_eq!(
        ui["state"],
        target.code.context("XML repository code")?.as_str()
    );
    assert_eq!(ui["details"].as_str(), target.details.as_deref());
    assert_eq!(ui["dirty"], target.dirty.unwrap_or(false));
    assert_eq!(target.entries.len(), 2);
    assert_eq!(
        matrix["rows"].as_array().context("UI rows")?.len(),
        target.entries.len()
    );
    for entry in target.entries {
        let ResultEntry::Status(status) = entry else {
            anyhow::bail!("unexpected entry in XML status view: {entry:?}");
        };
        let package = status.package.context("XML package name")?;
        let ui = row(&matrix, package.as_str());
        assert_eq!(
            ui["codes"][0],
            status.code.context("XML package code")?.as_str(),
            "{package}"
        );
        assert_eq!(
            ui["details"]["0"].as_str(),
            status.details.first().map(String::as_str),
            "{package}"
        );
    }
    build.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "等待 OBSR-27：XML _log"]
async fn log_download_matches_the_raw_build_log_byte_for_byte() -> Result<()> {
    let build = Build::start().await?;
    let content = b"building\r\n\xff\x00failed\n";
    build.archive(content).await?;
    let idp = MockServer::start().await;
    let router = replica(&build, &idp).await?;
    let request = Request::get("/build/Factory/standard/x86_64/hello/_log")
        .header(header::AUTHORIZATION, "Bearer reader");
    let legacy = bytes(&router, request).await?;
    let ui = bytes(&router, Request::get(format!("{LOG}/download?which=last"))).await?;
    assert_eq!(legacy.as_ref(), content);
    assert_eq!(ui, legacy);
    build.close().await;
    Ok(())
}
