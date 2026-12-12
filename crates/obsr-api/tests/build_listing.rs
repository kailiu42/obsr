#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use build_reads::FakeBuildReads;
use obsr_model::xml;
use support::{ADMIN, BOB, SourceApi};

#[tokio::test]
async fn walk_visible_targets_and_list_scheduler_flavors() {
    let reads = Arc::new(FakeBuildReads::default());
    reads.set_results(
        xml::from_str(
            r#"<resultlist><result project="Core" repository="standard" arch="x86_64">
           <status package="app:debug" code="building"/></result></resultlist>"#,
        )
        .expect("status fixture"),
    );
    let api = SourceApi::configured(None, |api, _| api.with_build_reads(reads)).await;
    for (name, meta) in [
        (
            "Core",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("Hidden", "<project><access><disable/></access></project>"),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/{name}/_meta"),
            Some(ADMIN),
            meta,
        )
        .await
        .assert_ok();
    }
    for (path, expected) in [
        ("/build", "Core"),
        ("/build/Core", "standard"),
        ("/build/Core/standard", "x86_64"),
        ("/build/Core/standard/x86_64", "app:debug"),
    ] {
        api.call(Method::GET, path, None, "")
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        if path == "/build" {
            response.assert_api_xml(StatusCode::OK, "directory.xsd");
        } else {
            response.assert_backend_xml(StatusCode::OK, "directory.xsd");
        }
        assert!(response.text().contains(&format!("name=\"{expected}\"")));
        assert!(!response.text().contains("Hidden"));
        api.call(Method::GET, &format!("{path}?extra=1"), Some(BOB), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "400");
    }
    for path in [
        "/build/Hidden",
        "/build/Hidden/standard",
        "/build/Hidden/standard/x86_64",
        "/build/Missing",
        "/build/Core/missing",
        "/build/Core/standard/i586",
    ] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_api_xml(StatusCode::NOT_FOUND, "status.rng");
    }
    api.close().await;
}
