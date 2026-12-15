#![cfg(feature = "test-support")]

use std::fs;

use obsr_model::service::ServiceSelection;
use obsr_osc_core::api::ApiClient;
use obsr_osc_core::config::Config;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use obsr_osc_core::wc::checkout::{CheckoutOptions, init_package};
use obsr_osc_core::wc::service::run_local;

const PROJECT_SERVICES: &str =
    "<services><service name=\"set_version\" mode=\"manual\" /></services>";

#[tokio::test]
async fn unselected_inherited_services_do_not_need_a_sandbox_or_clear_existing_results() {
    let server = ScriptedServer::start(vec![
        ScriptedStep::new("POST", "/source/P/K?cmd=getprojectservices", 404, ""),
        ScriptedStep::new(
            "POST",
            "/source/P/_project?cmd=getprojectservices",
            200,
            PROJECT_SERVICES,
        ),
    ])
    .await;
    let temp = tempfile::tempdir().expect("test directory");
    let uri = server.uri();
    let rc = temp.path().join("oscrc");
    fs::write(
        &rc,
        format!("[general]\napiurl={uri}\n[{uri}]\nallow_http=1\n"),
    )
    .expect("write client configuration");
    let host = Config::load(Some(&rc), Some(&uri), &[], None)
        .expect("client config")
        .active;
    let url = host.apiurl.clone();
    let client = ApiClient::secondary(host, temp.path().join("tokens")).expect("client");
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("checkout");
    let package =
        init_package(&root, &url, "P", "K", &CheckoutOptions::default()).expect("working copy");
    let local = b"<services><service name=\"set_version\" /></services>";
    fs::write(root.join("_service"), local).expect("default package service");
    let old = root.join("_service:set_version:previous.spec");
    fs::write(&old, b"previous result").expect("existing generated source");
    let manifest = package.store.files_raw().expect("manifest before run");

    run_local(
        &remote,
        &package,
        ServiceSelection::PreCommit,
        None,
        |line| {
            panic!("no service should run at precommit: {line}");
        },
    )
    .await
    .expect("precommit ignores default and manual definitions");

    server
        .verify()
        .expect("project service discovery for a new package");
    assert_eq!(fs::read(old).expect("prior result"), b"previous result");
    assert_eq!(
        package.store.files_raw().expect("manifest after run"),
        manifest
    );
    assert!(!root.join(".old").exists());
}
