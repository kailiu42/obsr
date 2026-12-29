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
        ScriptedStep::new("POST", "/source/P/K?cmd=getprojectservices", 404, "")
            .with_response_header("X-Opensuse-Errorcode", "unknown_package"),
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
    let local = br#"<services>
<service name="set_version"/>
<service name="obs_scm" mode="manual"/>
<service name="cargo_vendor" mode="disabled"/>
</services>"#;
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

#[tokio::test]
async fn project_service_lookup_does_not_retry_the_project_itself() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/source/P/_project?cmd=getprojectservices",
        404,
        "",
    )
    .with_response_header("X-Opensuse-Errorcode", "unknown_package")])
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

    let error = remote
        .project_services("P", "_project")
        .await
        .expect_err("missing _project must propagate");
    assert_eq!(error.to_string(), "HTTP Error 404: Not Found");
    server.verify().expect("exactly one _project lookup");
}

#[tokio::test]
async fn invalid_selected_services_fail_before_any_step_runs() {
    let cases = [
        (ServiceSelection::PreCommit, "localonly", None),
        (ServiceSelection::ManualRun, "manual", None),
        (ServiceSelection::DisabledRun, "disabled", None),
        (ServiceSelection::RunAll, "manual", None),
        (ServiceSelection::PreCommit, "disabled", Some("obs_scm")),
    ];
    let server = ScriptedServer::start((0..=cases.len()).map(|_| {
        ScriptedStep::new(
            "POST",
            "/source/P/K?cmd=getprojectservices",
            200,
            "<services/>",
        )
    }))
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
    let old = root.join("_service:set_version:previous.spec");
    fs::write(&old, b"previous result").expect("existing generated source");
    let manifest = package.store.files_raw().expect("manifest before run");

    for (selection, mode, single) in cases {
        fs::write(
            root.join("_service"),
            format!(
                r#"<services>
<service name="set_version" mode="{mode}"><param name="version">1</param></service>
<service name="obs_scm" mode="{mode}"/>
</services>"#
            ),
        )
        .expect("package services");
        let error = run_local(&remote, &package, selection, single, |line| {
            panic!("no service should run for {selection:?}: {line}");
        })
        .await
        .expect_err("selected unknown program");
        assert!(
            error.to_string().contains("unsupported source service"),
            "{error}"
        );
        assert!(!root.join(".old").exists());
    }

    fs::write(
        root.join("_service"),
        format!(
            r#"<services>
<service name="set_version" mode="localonly"><param name="version">1</param></service>
<service name="set_version" mode="localonly"><param name="regex">{}</param></service>
</services>"#,
            "x".repeat(64 * 1024)
        ),
    )
    .expect("valid definition with an oversized local argument");
    let error = run_local(
        &remote,
        &package,
        ServiceSelection::PreCommit,
        None,
        |line| {
            panic!("a later step failed preflight; no service should run: {line}");
        },
    )
    .await
    .expect_err("Podman argument size limit");
    assert!(
        error
            .to_string()
            .contains("arguments exceed the size limit"),
        "{error}"
    );
    assert!(!root.join(".old").exists());
    assert_eq!(fs::read(old).expect("prior result"), b"previous result");
    assert_eq!(
        package.store.files_raw().expect("manifest after run"),
        manifest
    );
    server.verify().expect("project service discovery per run");
}
