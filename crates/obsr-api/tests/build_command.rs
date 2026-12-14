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
use obsr_model::types::{PackageCode, ProjectName, Prp, RepoName};
use serde_json::json;
use support::{ADMIN, ALICE, BOB, SourceApi, ui_session};
use ui_builds::{EVENTS, Events, build_reads::FakeBuildReads, snapshot};

const REPOSITORIES: &str = r#"
    <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
    <repository name="extra"><arch>x86_64</arch></repository>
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
async fn checks_visibility_then_command_then_permission() {
    let (api, control, _) = fixture().await;
    create_project(&api, "Locked", "").await;
    api.call(
        Method::PUT,
        "/source/Locked/pkg/_meta",
        Some(ADMIN),
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await
    .assert_ok();
    create_project(&api, "Locked", "<lock><enable/></lock>").await;
    create_project(&api, "Hidden", "<access><disable/></access>").await;
    create_project(&api, "home:bob", "").await;

    for uri in [
        "/build/Example?cmd=rebuild",
        "/build/Example?cmd=rebuild&package=pkg",
    ] {
        let anonymous = api.call(Method::POST, uri, None, "").await;
        anonymous.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            anonymous.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("Bearer challenge")
                .starts_with("Bearer ")
        );
    }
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
            "/build/Example?cmd=restartbuild",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on project Example",
        ),
        (
            "/build/Example?cmd=sendsysrq&sysrq=l",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on project Example",
        ),
        (
            "/build/Locked?cmd=rebuild",
            ADMIN,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on project Locked",
        ),
        (
            "/build/Locked?cmd=rebuild&package=pkg",
            BOB,
            StatusCode::FORBIDDEN,
            "execute_cmd_no_permission",
            "No permission to execute command on package pkg",
        ),
    ] {
        api.call(Method::POST, uri, Some(token), "")
            .await
            .assert_error_summary(status, code, summary);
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
async fn package_maintainer_can_dispatch_all_commands_for_package_and_flavor() {
    let (api, control, _) = fixture().await;
    let mut selection = BuildControlQuery::new("Example".parse().expect("test project"));
    let repository: RepoName = "standard".parse().expect("test repository");
    let prp = Prp::new(selection.project.clone(), repository.clone());
    selection.repository = Some(repository);
    selection.arch = Some("aarch64".parse().expect("test architecture"));
    selection.code = Some(PackageCode::Failed);
    selection.lastbuild = true;
    let key = "l".parse().expect("valid sysrq key");

    for (wire, package) in [("pkg", "pkg"), ("pkg%3Aflavor", "pkg:flavor")] {
        selection.packages = vec![package.parse().expect("test package selector")];
        let path = format!("/build/Example?repository=standard&arch=aarch64&package={wire}");
        for (command, expected) in [
            ("rebuild", Call::Rebuild(selection.clone())),
            ("abortbuild", Call::Abort(selection.clone())),
            ("restartbuild", Call::Restart(selection.clone())),
            ("killbuild", Call::Abort(selection.clone())),
            ("wipe", Call::Wipe(selection.clone())),
            ("sendsysrq&sysrq=l", Call::Sysrq(selection.clone(), key)),
        ] {
            api.call(
                Method::POST,
                &format!("{path}&cmd={command}&code=failed&lastbuild"),
                Some(BOB),
                "",
            )
            .await
            .assert_backend_ok();
            assert_eq!(control.take_calls(), [expected], "{command}: {package}");
        }

        api.call(
            Method::POST,
            &format!("{path}&cmd=unpublish"),
            Some(BOB),
            "",
        )
        .await
        .assert_backend_ok();
        assert_eq!(
            control.take_calls(),
            [Call::Unpublish {
                prp: prp.clone(),
                arch: selection.arch.clone(),
                packages: selection.packages.clone(),
            }],
            "unpublish: {package}"
        );
    }
    api.close().await;
}

#[tokio::test]
async fn denies_package_commands_before_dispatch_if_any_package_cannot_be_modified() {
    let (api, control, _) = fixture().await;
    api.call(
        Method::PUT,
        "/source/Example/other/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Example/locked/_meta",
        Some(ADMIN),
        r#"<package><person userid="bob" role="maintainer"/><lock><enable/></lock></package>"#,
    )
    .await
    .assert_ok();

    for (packages, name) in [
        ("pkg&package=other&package=absent", "other"),
        ("absent%3Aflavor", "absent:flavor"),
        ("pkg%2Fbad", "pkg/bad"),
        ("", ""),
        ("locked%3Aflavor", "locked:flavor"),
    ] {
        let response = api
            .call(
                Method::POST,
                &format!("/build/Example?cmd=rebuild&package={packages}"),
                Some(BOB),
                "",
            )
            .await;
        response.assert_error(StatusCode::FORBIDDEN, "execute_cmd_no_permission");
        // The empty selector leaves a trailing space in the wire summary.
        let xml = format!("<summary>No permission to execute command on package {name}</summary>");
        assert!(response.text().contains(&xml), "{}", response.text());
        assert!(control.take_calls().is_empty(), "{packages}");
    }
    api.close().await;
}

#[tokio::test]
async fn dispatches_distinct_filter_combinations_and_unpublishes_whole_repositories() {
    let (api, control, _) = fixture().await;
    let project: ProjectName = "Example".parse().expect("test project");
    for (cmd, call) in [
        ("rebuild", Call::Rebuild as fn(BuildControlQuery) -> Call),
        ("restartbuild", Call::Restart),
    ] {
        api.call(
            Method::POST,
            &format!(
                "/build/Example?cmd={cmd}&repository=extra&repository=standard&repository=extra\
                 &arch=x86_64&arch=aarch64&code=failed&code=broken&package=pkg%3Adebug"
            ),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        let mut expected = Vec::new();
        for repo in ["extra", "standard"] {
            for arch in ["x86_64", "aarch64"] {
                for code in [PackageCode::Failed, PackageCode::Broken] {
                    let mut query = BuildControlQuery::new(project.clone());
                    query.repository = Some(repo.parse().expect("test repository"));
                    query.arch = Some(arch.parse().expect("test architecture"));
                    query.packages = vec!["pkg:debug".parse().expect("test package flavor")];
                    query.code = Some(code);
                    expected.push(call(query));
                }
            }
        }
        assert_eq!(control.take_calls(), expected, "{cmd}");
    }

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
            .map(|repo| Call::Unpublish {
                prp: Prp::new(project.clone(), repo.parse().expect("repository")),
                arch: None,
                packages: Vec::new(),
            })
            .collect();
        assert_eq!(control.take_calls(), expected);
    }
    api.close().await;
}

#[tokio::test]
async fn filters_unpublish_by_packages_and_each_repositorys_architectures() {
    let (api, control, _) = fixture().await;
    let project: ProjectName = "Example".parse().expect("test project");
    let standard = Prp::new(project.clone(), "standard".parse().expect("repository"));
    let extra = Prp::new(project, "extra".parse().expect("repository"));
    for (query, targets) in [
        ("arch=aarch64", &[(standard.clone(), Some("aarch64"))][..]),
        (
            "arch=x86_64&arch=aarch64&arch=ppc64le",
            &[
                (standard.clone(), Some("x86_64")),
                (standard.clone(), Some("aarch64")),
                (extra.clone(), Some("x86_64")),
            ][..],
        ),
        ("lastbuild", &[(standard, None), (extra, None)][..]),
    ] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd=unpublish&package=pkg%3Adebug&comment=cleanup&{query}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        let expected: Vec<_> = targets
            .iter()
            .map(|(prp, arch)| Call::Unpublish {
                prp: prp.clone(),
                arch: arch.map(|arch| arch.parse().expect("test architecture")),
                packages: vec!["pkg:debug".parse().expect("test package flavor")],
            })
            .collect();
        assert_eq!(control.take_calls(), expected, "{query}");
    }
    api.close().await;
}

#[tokio::test]
async fn rejects_unpublish_without_matching_arches_or_with_code() {
    let (api, control, _) = fixture().await;
    for (query, summary) in [
        ("arch=ppc64le", "no repository defined"),
        ("code=failed", "code filter not supported for unpublish"),
    ] {
        let response = api
            .call(
                Method::POST,
                &format!("/build/Example?cmd=unpublish&{query}"),
                Some(ALICE),
                "",
            )
            .await;
        response.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        assert!(response.text().contains(summary), "{}", response.text());
    }
    api.call(
        Method::POST,
        "/build/Example?cmd=unpublish&arch=x86_64&package=absent",
        Some(ALICE),
        "",
    )
    .await
    .assert_error_summary(
        StatusCode::NOT_FOUND,
        "unknown_package",
        "unknown package: absent",
    );
    assert!(control.take_calls().is_empty());
    api.close().await;
}

#[tokio::test]
async fn forwards_lastbuild_with_code_and_accepts_comments() {
    let (api, control, _) = fixture().await;
    let mut selection = BuildControlQuery::new("Example".parse().expect("test project"));
    selection.code = Some(PackageCode::Failed);
    let key = "l".parse().expect("valid sysrq key");
    for (flag, enabled) in [("lastbuild", true), ("lastbuild=0", false)] {
        selection.lastbuild = enabled;
        for (command, expected) in [
            ("rebuild&sysrq=s", Call::Rebuild(selection.clone())),
            ("abortbuild", Call::Abort(selection.clone())),
            ("wipe", Call::Wipe(selection.clone())),
            ("restartbuild", Call::Restart(selection.clone())),
            ("sendsysrq&sysrq=l", Call::Sysrq(selection.clone(), key)),
        ] {
            api.call(
                Method::POST,
                &format!("/build/Example?cmd={command}&code=failed&comment=testing&{flag}"),
                Some(ALICE),
                "",
            )
            .await
            .assert_backend_ok();
            assert_eq!(control.take_calls(), [expected], "{command}&{flag}");
        }
    }
    api.close().await;
}

#[tokio::test]
async fn sends_valid_sysrq_keys_and_ignores_missing_or_invalid_keys() {
    let (api, control, _) = fixture().await;
    let query = BuildControlQuery::new("Example".parse().expect("test project"));
    for (wire, expected) in [("l", "l"), ("%20", " "), ("0", "0")] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd=sendsysrq&sysrq={wire}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        let key = expected.parse().expect("valid sysrq key");
        assert_eq!(control.take_calls(), [Call::Sysrq(query.clone(), key)]);
    }
    for query in ["&sysrq=s", "", "&sysrq="] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd=sendsysrq{query}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_backend_ok();
        assert!(control.take_calls().is_empty(), "{query}");
    }
    api.close().await;
}

#[tokio::test]
async fn bounds_distinct_command_combinations_before_any_dispatch() {
    let (api, control, _) = fixture().await;
    let mut filters = String::from("&repository=standard&repository=extra&repository=standard");
    for n in 0..128 {
        filters.push_str(&format!("&code=c{n}"));
    }
    for command in ["rebuild", "restartbuild", "sendsysrq&sysrq=l"] {
        let path = format!("/build/Example?cmd={command}{filters}");
        api.call(Method::POST, &path, Some(ALICE), "")
            .await
            .assert_backend_ok();
        assert_eq!(control.take_calls().len(), 256, "{command}");

        for extra in ["&code=failed", "&arch=x86_64&arch=aarch64"] {
            api.call(Method::POST, &format!("{path}{extra}"), Some(ALICE), "")
                .await
                .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
            assert!(control.take_calls().is_empty(), "{command}{extra}");
        }
    }
    api.call(
        Method::POST,
        &format!("/build/Example?cmd=sendsysrq&sysrq=s{filters}&code=failed"),
        Some(ALICE),
        "",
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    assert!(control.take_calls().is_empty());
    api.close().await;
}

#[tokio::test]
async fn rejects_invalid_parameters_and_missing_resources_before_dispatch() {
    let (api, control, _) = fixture().await;
    for (query, status, code) in [
        (
            "cmd=wipe&wipe=build",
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
    for command in ["rebuild", "restartbuild", "sendsysrq&sysrq=s"] {
        api.call(
            Method::POST,
            &format!("/build/Example?cmd={command}&package=pkg&package=absent&package=missing"),
            Some(ALICE),
            "",
        )
        .await
        .assert_error_summary(
            StatusCode::NOT_FOUND,
            "unknown_package",
            "unknown package: absent missing",
        );
    }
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
