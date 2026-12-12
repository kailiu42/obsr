#[path = "support/build_control.rs"]
mod build_control;
#[path = "support/source.rs"]
pub mod support;
#[path = "support/ui_builds.rs"]
pub mod ui_builds;

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_control::{Call, FakeBuildControl};
use obsr_api::SseOptions;
use obsr_backend::BuildControlQuery;
use obsr_model::types::{PackageCode, ProjectName, Prp};
use serde_json::json;
use support::{ADMIN, ALICE, BOB, SourceApi, ui_session};
use ui_builds::{EVENTS, Events, build_reads::FakeBuildReads, snapshot};

const REPOSITORIES: &str = r#"
    <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
    <repository name="extra"><arch>x86_64</arch><arch>aarch64</arch></repository>
"#;

async fn create_project(api: &SourceApi, project: &str, options: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{project}/_meta"),
        Some(ADMIN),
        format!("<project>{options}{REPOSITORIES}</project>"),
    )
    .await
    .assert_ok();
}

async fn fixture() -> (SourceApi, Arc<FakeBuildControl>, Arc<FakeBuildReads>) {
    let control = Arc::new(FakeBuildControl::default());
    let reads = Arc::new(FakeBuildReads::default());
    reads.set_results(snapshot(PackageCode::Building));
    let api = SourceApi::configured(None, |api, _| {
        api.with_build_control(control.clone())
            .with_build_reads(reads.clone())
            .with_sse_options(SseOptions {
                poll_interval: Duration::from_secs(300),
                ..SseOptions::default()
            })
    })
    .await;
    for token in [ALICE, BOB] {
        api.call(Method::GET, "/source", Some(token), "")
            .await
            .assert_status(StatusCode::OK);
    }
    create_project(
        &api,
        "Example",
        r#"<person userid="alice" role="maintainer"/>"#,
    )
    .await;
    api.call(
        Method::PUT,
        "/source/Example/pkg/_meta",
        Some(ADMIN),
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await
    .assert_ok();
    (api, control, reads)
}

#[tokio::test]
async fn requires_project_change_and_checks_visibility_then_command_then_permission() {
    let (api, control, _) = fixture().await;
    create_project(&api, "Locked", "<lock><enable/></lock>").await;
    create_project(&api, "Hidden", "<access><disable/></access>").await;
    create_project(&api, "home:bob", "").await;

    let anonymous = api
        .call(Method::POST, "/build/Example?cmd=rebuild", None, "")
        .await;
    anonymous.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
    assert!(
        anonymous.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("Bearer challenge")
            .starts_with("Bearer ")
    );
    for (uri, token, status, code, summary) in [
        (
            "/build/Missing",
            ADMIN,
            StatusCode::NOT_FOUND,
            "unknown_project",
            "Project not found: Missing",
        ),
        (
            "/build/Hidden?cmd=typo",
            BOB,
            StatusCode::NOT_FOUND,
            "unknown_project",
            "Project not found: Hidden",
        ),
        (
            "/build/Example?unknown=1",
            BOB,
            StatusCode::BAD_REQUEST,
            "missing_parameter",
            "Missing parameter 'cmd'",
        ),
        (
            "/build/Example?cmd=typo",
            BOB,
            StatusCode::BAD_REQUEST,
            "illegal_request",
            "unsupported POST command typo to /build/Example",
        ),
        (
            "/build/Example?cmd=rebuild",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on project Example",
        ),
        (
            "/build/Example?cmd=rebuild&package=pkg",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on package pkg",
        ),
        (
            "/build/Example?cmd=rebuild&package=absent",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on package absent",
        ),
        (
            "/build/Locked?cmd=rebuild",
            ADMIN,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on project Locked",
        ),
    ] {
        let response = api.call(Method::POST, uri, Some(token), "").await;
        response.assert_error(status, code);
        assert!(response.text().contains(summary), "{}", response.text());
    }
    assert!(control.take_calls().is_empty());

    for (project, token) in [("Example", ALICE), ("Example", ADMIN), ("home:bob", BOB)] {
        api.call(
            Method::POST,
            &format!("/build/{project}?cmd=rebuild"),
            Some(token),
            "",
        )
        .await
        .assert_backend_ok();
        let query = BuildControlQuery::new(project.parse().expect("test project"));
        assert_eq!(control.take_calls(), [Call::Rebuild(query)]);
    }
    api.close().await;
}

#[tokio::test]
async fn dispatches_distinct_filter_combinations_and_unpublishes_whole_repositories() {
    let (api, control, _) = fixture().await;
    api.call(
        Method::POST,
        concat!(
            "/build/Example?cmd=rebuild&repository=extra&repository=standard&repository=extra",
            "&arch=x86_64&arch=aarch64&code=failed&code=broken&package=pkg%3Adebug"
        ),
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_ok();
    let project: ProjectName = "Example".parse().expect("test project");
    let mut expected = Vec::new();
    for repo in ["extra", "standard"] {
        for arch in ["x86_64", "aarch64"] {
            for code in [PackageCode::Failed, PackageCode::Broken] {
                let mut query = BuildControlQuery::new(project.clone());
                query.repository = Some(repo.parse().expect("test repository"));
                query.arch = Some(arch.parse().expect("test architecture"));
                query.packages = vec!["pkg:debug".parse().expect("test package flavor")];
                query.code = Some(code);
                expected.push(Call::Rebuild(query));
            }
        }
    }
    assert_eq!(control.take_calls(), expected);

    let query = BuildControlQuery::new(project.clone());
    for cmd in ["killbuild", "abortbuild"] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd={cmd}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        assert_eq!(control.take_calls(), [Call::Abort(query.clone())]);
    }
    api.call(Method::POST, "/build/Example?cmd=wipe", Some(ALICE), "")
        .await
        .assert_backend_ok();
    assert_eq!(control.take_calls(), [Call::Wipe(query)]);

    for (query, repositories) in [
        ("&repository=extra&repository=extra", &["extra"][..]),
        ("", &["standard", "extra"][..]),
    ] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd=unpublish{query}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        let expected: Vec<_> = repositories
            .iter()
            .map(|repo| {
                Call::Unpublish(Prp::new(project.clone(), repo.parse().expect("repository")))
            })
            .collect();
        assert_eq!(control.take_calls(), expected);
    }
    api.close().await;
}

#[tokio::test]
async fn bounds_distinct_command_combinations_before_any_dispatch() {
    let (api, control, _) = fixture().await;
    let mut path = String::from(
        "/build/Example?cmd=rebuild&repository=standard&repository=extra&repository=standard",
    );
    for n in 0..128 {
        path.push_str(&format!("&code=c{n}"));
    }
    api.call(Method::POST, &path, Some(ALICE), "")
        .await
        .assert_backend_ok();
    assert_eq!(control.take_calls().len(), 256);

    for extra in ["&code=failed", "&arch=x86_64&arch=aarch64"] {
        api.call(Method::POST, &format!("{path}{extra}"), Some(ALICE), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
        assert!(control.take_calls().is_empty());
    }
    api.close().await;
}

#[tokio::test]
async fn rejects_invalid_parameters_and_missing_resources_before_dispatch() {
    let (api, control, _) = fixture().await;
    for (query, status, code) in [
        ("cmd=restartbuild", StatusCode::BAD_REQUEST, "unsupported"),
        (
            "cmd=sendsysrq&sysrq=s",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=wipe&wipe=build",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=rebuild&lastbuild",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=rebuild&lastbuild=0",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=unpublish&package=pkg",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=unpublish&code=failed",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=unpublish&arch=x86_64",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "cmd=unpublish&repository=standard&repository=absent",
            StatusCode::NOT_FOUND,
            "unknown_repository",
        ),
    ] {
        api.call(
            Method::POST,
            &format!("/build/Example?{query}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_error(status, code);
    }
    for query in [
        "cmd=rebuild&cmd=wipe",
        "cmd=rebuild&lastbuild=true",
        "cmd=rebuild&other=1",
    ] {
        let response = api
            .call(
                Method::POST,
                &format!("/build/Example?{query}"),
                Some(ALICE),
                "",
            )
            .await;
        response.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        if query.ends_with("&other=1") {
            assert!(response.text().contains("unknown parameter 'other'"));
        }
    }
    let missing = api
        .call(
            Method::POST,
            "/build/Example?cmd=rebuild&package=pkg&package=absent&package=missing",
            Some(ALICE),
            "",
        )
        .await;
    missing.assert_error(StatusCode::NOT_FOUND, "unknown_package");
    assert!(missing.text().contains("unknown package: absent missing"));
    assert!(control.take_calls().is_empty());
    api.close().await;
}

#[tokio::test]
async fn successful_command_wakes_an_already_subscribed_results_stream() {
    let (api, _, reads) = fixture().await;
    let cookie = api.session(ALICE).await;
    let response = api
        .send_raw(
            Request::get(EVENTS)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("SSE request"),
        )
        .await;
    let mut stream = Events::new(response);
    let initial = stream.next("reset").await;
    reads.set_results(snapshot(PackageCode::Scheduled));
    api.call(Method::POST, "/build/Example?cmd=rebuild", Some(ALICE), "")
        .await
        .assert_backend_ok();
    let changed = stream.next("result").await;
    assert_ne!(changed.id, initial.id);
    assert_eq!(
        changed.data,
        json!({
            "repository": "standard",
            "arch": "x86_64",
            "package": "pkg",
            "code": "scheduled",
            "details": null
        })
    );
    drop(stream);
    api.close().await;
}
