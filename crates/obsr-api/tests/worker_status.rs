#[path = "support/source.rs"]
pub mod support;
#[path = "support/workers.rs"]
mod workers;

use std::sync::Arc;

use axum::http::{Method, StatusCode, header};
use obsr_model::xml::{self, WorkerStatus};
use support::{ADMIN, BOB, SourceApi};
use workers::Workers;

const PATHS: [&str; 3] = [
    "/worker/_status",
    "/build/_workerstatus",
    "/status/workerstatus?partition=ignored",
];

fn snapshot() -> WorkerStatus {
    xml::from_str(
        r#"<workerstatus clients="5">
          <idle workerid="idle" hostarch="x86_64" uri="http://private-idle"/>
          <building workerid="one" hostarch="x86_64" arch="i586" starttime="11"
            project="Core" repository="standard" package="core" uri="http://private-one"/>
          <building workerid="two" hostarch="x86_64" arch="i586" starttime="12"
            project="Hidden" repository="secret-repo" package="secret-pkg" uri="http://private-two"/>
          <building workerid="three" hostarch="x86_64" arch="x86_64" starttime="13"
            project="Team" repository="team-repo" package="team-pkg"/>
          <building workerid="four" hostarch="x86_64" arch="x86_64" starttime="14"
            project="Gone" repository="old-repo" package="old-pkg"/>
          <waiting arch="i586" jobs="0"/>
          <blocked arch="i586" jobs="2"/>
          <buildavg arch="i586" buildavg="1200"/>
          <partition>
            <daemon type="srcserver" state="dead"/>
            <daemon type="scheduler" arch="i586" state="running" starttime="1797081605">
              <queue high="1" med="2" low="3" next="4"/>
            </daemon>
          </partition>
        </workerstatus>"#,
    )
    .expect("worker snapshot")
}

async fn fixture() -> SourceApi {
    let api = SourceApi::configured(None, |api, _| {
        api.with_workers(Arc::new(Workers(snapshot())))
    })
    .await;
    // Provision bob before referencing him in project metadata.
    api.call(Method::GET, "/source", Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);
    api
}

#[tokio::test]
async fn aliases_require_login() {
    let api = fixture().await;
    for path in PATHS {
        let anonymous = api.call(Method::GET, path, None, "").await;
        anonymous.assert_status(StatusCode::UNAUTHORIZED);
        assert!(anonymous.headers.contains_key(header::WWW_AUTHENTICATE));
    }
    api.close().await;
}

#[tokio::test]
async fn checkconstraints_requires_login_and_is_unsupported_without_looking_up_projects() {
    let api = SourceApi::start().await;
    api.call(
        Method::PUT,
        "/source/Hidden/_meta",
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();

    let path = "/worker?cmd=checkconstraints&project=Hidden&package=pkg";
    let anonymous = api.call(Method::POST, path, None, "").await;
    anonymous.assert_status(StatusCode::UNAUTHORIZED);
    assert!(anonymous.headers.contains_key(header::WWW_AUTHENTICATE));

    let hidden = api.call(Method::POST, path, Some(BOB), "").await;
    hidden.assert_error_summary(
        StatusCode::BAD_REQUEST,
        "unsupported",
        "Unsupported: checkconstraints",
    );
    let missing = api
        .call(
            Method::POST,
            "/worker?cmd=checkconstraints&project=Gone&package=pkg",
            Some(BOB),
            "",
        )
        .await;
    missing.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(hidden.text(), missing.text());

    for path in [
        "/worker",
        "/worker?cmd=unknown",
        "/worker/command/run?cmd=checkconstraints",
    ] {
        api.call(Method::POST, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, "not_found");
    }
    api.call(Method::GET, path, Some(BOB), "")
        .await
        .assert_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    api.close().await;
}

#[tokio::test]
async fn aliases_mask_only_inaccessible_assignments_and_preserve_scheduler_status() {
    let api = fixture().await;
    for (name, meta) in [
        ("Core", "<project/>"),
        ("Hidden", "<project><access><disable/></access></project>"),
        (
            "Team",
            r#"<project><person userid="bob" role="maintainer"/><access><disable/></access></project>"#,
        ),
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
    let mut expected = snapshot();
    expected.idle[0].uri = None;
    for job in &mut expected.building {
        job.uri = None;
    }
    // Gone has no policy record, so even the administrator gets UnknownProject.
    expected.building[3].hide();
    let admin = api.call(Method::GET, PATHS[0], Some(ADMIN), "").await;
    admin.assert_api_wire_xml(StatusCode::OK);
    assert_eq!(
        xml::from_str::<WorkerStatus>(admin.text()).expect("admin snapshot"),
        expected
    );
    assert_eq!(admin.text().matches("hidden=").count(), 1);

    expected.building[1].hide();
    let mut first = None;
    for path in PATHS {
        let result = api.call(Method::GET, path, Some(BOB), "").await;
        result.assert_api_wire_xml(StatusCode::OK);
        let body = result.text();
        assert_eq!(
            xml::from_str::<WorkerStatus>(body).expect("snapshot"),
            expected
        );
        assert_eq!(body.matches("hidden=\"true\"").count(), 2);
        assert_eq!(body.matches("hidden=").count(), 2);
        for field in ["project", "repository", "package"] {
            assert_eq!(body.matches(&format!("{field}=\"---\"")).count(), 2);
        }
        for private in [
            "uri=",
            "Hidden",
            "Gone",
            "secret-repo",
            "secret-pkg",
            "old-repo",
            "old-pkg",
        ] {
            assert!(!body.contains(private), "exposed {private}");
        }
        assert_eq!(body, first.get_or_insert_with(|| body.to_owned()));
    }
    api.close().await;
}

#[tokio::test]
async fn policy_lookup_failure_returns_an_error_instead_of_a_partial_snapshot() {
    let api = fixture().await;
    sqlx::query("ALTER TABLE projects RENAME TO projects_unavailable")
        .execute(api.db().pool())
        .await
        .expect("break project lookups in the isolated database");
    let result = api.call(Method::GET, PATHS[0], Some(BOB), "").await;
    result.assert_error(StatusCode::INTERNAL_SERVER_ERROR, "uncaught_exception");
    assert!(!result.text().contains("<workerstatus"));
    api.close().await;
}
