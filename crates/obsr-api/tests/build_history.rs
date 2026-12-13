#[path = "support/source.rs"]
pub mod support;

use axum::http::{Method, StatusCode, header};
use obsr_db::auth::users::{PgUsers, Suspension, UserRepository};
use obsr_model::{
    types::BuildOutcome,
    xml::{
        self, ApiStatus, WireValue,
        history::{BuildHistory, JobHistList},
        status::StatusItem,
    },
};
use support::{ADMIN, BOB, SourceApi, TestResponse};

const PACKAGE: &str = "/build/Core/standard/x86_64/fakepackage/_history";
const JOBS: &str = "/build/Core/standard/x86_64/_jobhistory";
const PROJECT: &str = "/build/Core/_jobhistory";

async fn fixture() -> SourceApi {
    let api = SourceApi::start().await;
    for (uri, meta) in [
        (
            "/source/Core/_meta",
            r#"<project>
                <sourceaccess><disable/></sourceaccess>
                <binarydownload><disable/></binarydownload>
                <repository name="updates"><arch>aarch64</arch></repository>
                <repository name="standard"><arch>x86_64</arch></repository>
            </project>"#,
        ),
        ("/source/Core/fakepackage/_meta", "<package/>"),
        ("/source/Core/other/_meta", "<package/>"),
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
    ] {
        api.call(Method::PUT, uri, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    api
}

async fn get(api: &SourceApi, uri: &str) -> TestResponse {
    api.call(Method::GET, uri, Some(BOB), "").await
}

fn builds(response: &TestResponse) -> BuildHistory {
    response.assert_backend_wire_xml(StatusCode::OK);
    let history: BuildHistory = xml::from_str(response.text()).expect("build history");
    let mut schema_history = history.clone();
    // The backend emits duration; the upstream XSD predates the attribute.
    for entry in &mut schema_history.entries {
        entry.duration = None;
    }
    let doc = xml::to_string(&schema_history).expect("render history without duration");
    support::xml::validate(doc.as_bytes(), "buildhistory.xsd");
    history
}

fn jobs(response: &TestResponse) -> JobHistList {
    response.assert_backend_wire_xml(StatusCode::OK);
    let list: JobHistList = xml::from_str(response.text()).expect("job history");
    let serialized = xml::to_string(&list).expect("serialize job history");
    assert_eq!(
        xml::from_str::<JobHistList>(&serialized).expect("round-trip job history"),
        list
    );
    list
}

async fn seed_attempts(api: &SourceApi) {
    let pool = api.db().pool();
    sqlx::query(
        "INSERT INTO build_history (
            repository_id, arch, package_name, job_id, attempt, versrel,
            bcnt, srcmd5, rev, finished_at, duration_seconds
         )
         SELECT r.id, 'x86_64', 'fakepackage:debug', n, 1, '7-3', n,
                '2ac8bd685591b40e412ee99b182f94c2', n::text,
                to_timestamp(1492687500 + n), duration
         FROM repositories r JOIN projects p ON p.id = r.project_id
         CROSS JOIN (VALUES (1, 21), (2, NULL), (3, 37)) AS builds(n, duration)
         WHERE p.name = 'Core' AND r.name = 'standard'",
    )
    .execute(pool)
    .await
    .expect("insert successful package builds");
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt, rev,
            srcmd5, verifymd5, versrel, bcnt, ready_at, started_at, finished_at,
            code, worker_id, host_arch, reason
         )
         SELECT 'Core', repo, arch, package, id, 1, '1',
                '2ac8bd685591b40e412ee99b182f94c2', '2ac8bd685591b40e412ee99b182f94c2',
                '7-3', 1, to_timestamp(1492687344), to_timestamp(1492687470),
                to_timestamp(1492687507 + offset_seconds), code,
                'vagrant-openSUSE-Leap:1', 'x86_64', 'new build'
         FROM (VALUES
            ('standard', 'x86_64', 'fakepackage',       1, 'succeeded', 0),
            ('standard', 'x86_64', 'other',             2, 'failed',    0.5),
            ('standard', 'x86_64', 'fakepackage',       3, 'failed',    1),
            ('updates',  'aarch64', 'fakepackage:debug', 4, 'succeeded', 2),
            ('updates',  'aarch64', 'removed',          5, 'unchanged', 3)
         ) AS completed(repo, arch, package, id, code, offset_seconds)",
    )
    .execute(pool)
    .await
    .expect("insert attempts");
}

#[tokio::test]
async fn histories_preserve_wire_shape_filters_and_order() {
    let api = fixture().await;
    seed_attempts(&api).await;

    let path = "/build/Core/standard/x86_64/fakepackage:debug/_history?limit=2";
    let history = builds(&get(&api, path).await);
    let [older, newer] = history.entries.as_slice() else {
        panic!("expected the two most recent successful builds");
    };
    assert_eq!(older.time, Some(1_492_687_502));
    assert_eq!(older.build_count, Some(WireValue::Value(2)));
    assert_eq!(older.duration, None);
    assert_eq!(newer.time, Some(1_492_687_503));
    assert_eq!(newer.build_count, Some(WireValue::Value(3)));
    assert_eq!(newer.duration, Some(37));
    assert!(
        builds(&get(&api, PACKAGE).await).entries.is_empty(),
        "base package history does not include flavor builds"
    );

    let path = format!(
        "{JOBS}?package=fakepackage&package=other&package=other&code=succeeded&code=failed\
         &endtime_start=1492687507&endtime_end=1492687507"
    );
    let matching = jobs(&get(&api, &path).await);
    let [success, failure] = matching.jobs.as_slice() else {
        panic!("expected two distinct jobs in the inclusive ending second");
    };
    let mut upstream: JobHistList = xml::from_str(include_str!(
        "../../obsr-model/tests/data/upstream/samples/jobhistory.xml"
    ))
    .expect("parse upstream job history");
    let mut expected = upstream.jobs.remove(0);
    expected.code = BuildOutcome::Succeeded;
    expected.uri = None;
    assert_eq!(success, &expected);
    assert_eq!(failure.package.as_str(), "other");
    assert_eq!(failure.code, BuildOutcome::Failed);
    assert_eq!(failure.end_time, Some(WireValue::Value(1_492_687_507)));
    let path = format!("{path}&limit=1");
    assert_eq!(
        jobs(&get(&api, &path).await).jobs.as_slice(),
        std::slice::from_ref(failure)
    );

    let path = format!("{PROJECT}?package=fakepackage&package=fakepackage:debug&code=succeeded");
    let matching = jobs(&get(&api, &path).await);
    let [first, second] = matching.jobs.as_slice() else {
        panic!("expected matching jobs across both targets");
    };
    assert_eq!(
        first.repository.as_ref().map(|repo| repo.as_str()),
        Some("standard")
    );
    assert_eq!(
        first.arch.as_ref().map(|arch| arch.as_str()),
        Some("x86_64")
    );
    assert_eq!(
        second.repository.as_ref().map(|repo| repo.as_str()),
        Some("updates")
    );
    assert_eq!(
        second.arch.as_ref().map(|arch| arch.as_str()),
        Some("aarch64")
    );
    assert_eq!(second.package.as_str(), "fakepackage:debug");

    let removed = "/build/Core/updates/aarch64/_jobhistory?package=removed";
    assert_eq!(
        jobs(&get(&api, removed).await).jobs[0].package.as_str(),
        "removed"
    );
    let path = format!("{PROJECT}?package=fakepackage&package=removed");
    get(&api, &path)
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_package");
    api.close().await;
}

#[tokio::test]
async fn history_limits_apply_per_target_and_globally_when_requested() {
    let api = fixture().await;
    let pool = api.db().pool();
    sqlx::query(
        "INSERT INTO build_history (
            repository_id, arch, package_name, job_id, attempt, versrel, bcnt,
            srcmd5, finished_at
         )
         SELECT r.id, 'x86_64', 'fakepackage', n, 1, '1-1', n,
                '2ac8bd685591b40e412ee99b182f94c2', to_timestamp(n)
         FROM repositories r JOIN projects p ON p.id = r.project_id
         CROSS JOIN generate_series(1, 105) AS builds(n)
         WHERE p.name = 'Core' AND r.name = 'standard'",
    )
    .execute(pool)
    .await
    .expect("insert package builds for the default limit");
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, finished_at, code
         )
         SELECT 'Core', repo, arch, 'fakepackage', id_offset + n, 1,
                '2ac8bd685591b40e412ee99b182f94c2', '1-1', n, to_timestamp(n - 1),
                to_timestamp(n + time_offset), 'succeeded'
         FROM generate_series(1, 105) AS builds(n)
         CROSS JOIN (VALUES ('standard', 'x86_64', 1000, 0), ('updates', 'aarch64', 0, 0.5))
                    AS targets(repo, arch, id_offset, time_offset)",
    )
    .execute(pool)
    .await
    .expect("insert jobs across both targets");

    let history = builds(&get(&api, PACKAGE).await);
    assert_eq!(
        history
            .entries
            .iter()
            .map(|entry| entry.time)
            .collect::<Vec<_>>(),
        (6..=105).map(Some).collect::<Vec<_>>()
    );
    let target = jobs(&get(&api, JOBS).await);
    assert_eq!(
        target
            .jobs
            .iter()
            .map(|job| job.end_time)
            .collect::<Vec<_>>(),
        (6..=105)
            .map(|n| Some(WireValue::Value(n)))
            .collect::<Vec<_>>()
    );
    let project = jobs(&get(&api, PROJECT).await);
    assert_eq!(
        project
            .jobs
            .iter()
            .map(|job| job.end_time)
            .collect::<Vec<_>>(),
        (6..=105)
            .flat_map(|n| [Some(WireValue::Value(n)); 2])
            .collect::<Vec<_>>()
    );
    let limited = jobs(&get(&api, &format!("{PROJECT}?limit=3")).await);
    assert_eq!(limited.jobs, project.jobs[197..]);
    assert_eq!(
        limited.jobs[0]
            .repository
            .as_ref()
            .expect("repository")
            .as_str(),
        "updates",
        "fractional completion time determines which job survives the limit"
    );
    api.close().await;
}

#[tokio::test]
async fn lastfailures_selects_attempts_and_preserves_ties_in_the_project_merge() {
    let api = fixture().await;
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, finished_at, code
         )
         SELECT 'Core', repo, arch, package, id, 1,
                '2ac8bd685591b40e412ee99b182f94c2', '1-1', 1, to_timestamp(0),
                to_timestamp(finish), code
         FROM (VALUES
            ('standard', 'x86_64', 'fakepackage',        1, 'failed',     1),
            ('standard', 'x86_64', 'fakepackage',        2, 'succeeded',  2),
            ('standard', 'x86_64', 'fakepackage',        3, 'failed',     3),
            ('standard', 'x86_64', 'fakepackage',        4, 'succeeded', 10.25),
            ('standard', 'x86_64', 'fakepackage',        5, 'failed',    10.75),
            ('standard', 'x86_64', 'fakepackage',        6, 'failed',    11.5),
            ('standard', 'x86_64', 'other',              7, 'failed',     8.25),
            ('standard', 'x86_64', 'other',              8, 'failed',    13),
            ('updates',  'aarch64', 'fakepackage:debug', 9, 'succeeded', 10.9),
            ('updates',  'aarch64', 'fakepackage:debug', 10, 'failed',   12.25)
         ) AS completed(repo, arch, package, id, code, finish)",
    )
    .execute(api.db().pool())
    .await
    .expect("insert interleaved successes and failures across both targets");

    let path = format!("{JOBS}?code=lastfailures");
    let target = jobs(&get(&api, &path).await);
    assert_eq!(
        target
            .jobs
            .iter()
            .map(|job| (job.package.as_str(), job.code.as_str(), job.end_time))
            .collect::<Vec<_>>(),
        [
            ("fakepackage", "succeeded", Some(WireValue::Value(10))),
            ("fakepackage", "failed", Some(WireValue::Value(10))),
            ("other", "failed", Some(WireValue::Value(8))),
        ]
    );
    assert_eq!(
        jobs(&get(&api, &format!("{path}&package=other")).await).jobs,
        target.jobs[2..]
    );
    assert_eq!(
        jobs(&get(&api, &format!("{path}&limit=1&endtime_end=1")).await),
        target
    );

    // Mixed codes use normal history filters, so the limit and time bound apply.
    for codes in [
        "code=lastfailures&code=failed",
        "code=failed&code=lastfailures",
    ] {
        let path = format!("{JOBS}?{codes}&limit=1&endtime_end=8");
        assert_eq!(jobs(&get(&api, &path).await).jobs, target.jobs[2..]);
    }
    assert!(
        jobs(&get(&api, &format!("{path}&code=lastfailures")).await)
            .jobs
            .is_empty()
    );

    let path = format!("{PROJECT}?code=lastfailures");
    let project = jobs(&get(&api, &path).await);
    assert_eq!(
        project
            .jobs
            .iter()
            .map(|job| (
                job.repository
                    .as_ref()
                    .expect("project repository")
                    .as_str(),
                job.package.as_str(),
                job.code.as_str(),
            ))
            .collect::<Vec<_>>(),
        [
            ("standard", "other", "failed"),
            ("updates", "fakepackage:debug", "succeeded"),
            ("standard", "fakepackage", "succeeded"),
            ("standard", "fakepackage", "failed"),
            ("updates", "fakepackage:debug", "failed"),
        ],
        "completion times within the same second keep target metadata and package order"
    );
    assert_eq!(
        jobs(&get(&api, &format!("{path}&limit=3&endtime_start=99")).await).jobs,
        project.jobs[2..]
    );
    assert_eq!(jobs(&get(&api, &format!("{path}&limit=0")).await), project);
    api.close().await;
}

#[tokio::test]
async fn history_visibility_and_query_failures_are_obs_statuses() {
    let api = fixture().await;
    for uri in [PACKAGE, JOBS, PROJECT] {
        let response = api.call(Method::GET, uri, None, "").await;
        response.assert_api_xml(StatusCode::UNAUTHORIZED, "status.rng");
        assert!(
            response.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("challenge")
                .starts_with("Bearer ")
        );
        for hidden in ["Hidden", "Missing"] {
            get(&api, &uri.replace("Core", hidden))
                .await
                .assert_error(StatusCode::NOT_FOUND, "unknown_project");
        }
        let unknown = get(&api, &format!("{uri}?unexpected=1")).await;
        unknown.assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        let status: ApiStatus = xml::from_str(unknown.text()).expect("OBS error");
        assert!(
            status.items.iter().any(|item| matches!(
                item,
                StatusItem::Summary(summary) if summary.contains("unknown parameter 'unexpected'")
            )),
            "{}",
            unknown.text()
        );
        for query in ["limit=1&limit=2", "limit=-1", "limit=4294967296"] {
            get(&api, &format!("{uri}?{query}"))
                .await
                .assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        }
    }
    // recordings/upstream/p1/errors-backend/006-build-history-unknown-repository.body.xml
    for (target, summary) in [
        (
            "/build/Core/missing/x86_64",
            "project 'Core' has no repository 'missing'",
        ),
        (
            "/build/Core/standard/aarch64",
            "repository 'Core/standard' has no architecture 'aarch64'",
        ),
    ] {
        for endpoint in ["_jobhistory", "fakepackage/_history"] {
            get(&api, &format!("{target}/{endpoint}"))
                .await
                .assert_backend_error(StatusCode::NOT_FOUND, summary);
        }
    }
    get(&api, "/build/Core/standard/x86_64/missing/_history")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_package");
    get(&api, &format!("{PACKAGE}?code=lastfailures"))
        .await
        .assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
    for uri in [JOBS, PROJECT] {
        get(
            &api,
            &format!("{}?code=lastfailures", uri.replace("Core", "Hidden")),
        )
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
        for query in [
            "limit=-1",
            "limit=4294967296",
            "endtime_start=invalid",
            "endtime_end=9223372036854775807",
        ] {
            get(&api, &format!("{uri}?code=lastfailures&{query}"))
                .await
                .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
        }
        for query in [
            "endtime_start=1&endtime_start=2",
            "endtime_end=9223372036854775807",
        ] {
            get(&api, &format!("{uri}?{query}"))
                .await
                .assert_api_xml(StatusCode::BAD_REQUEST, "status.rng");
        }
    }
    let combinations = (0..17)
        .map(|n| format!("package=p{n}"))
        .chain((0..16).map(|n| format!("code=c{n}")))
        .collect::<Vec<_>>()
        .join("&");
    get(&api, &format!("{JOBS}?{combinations}"))
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");

    let mut tx = api.db().pool().begin().await.expect("begin suspension");
    let bob = PgUsers
        .get_by_login(&mut tx, &"bob".parse().expect("valid login"))
        .await
        .expect("load Bob")
        .expect("Bob was provisioned by authentication");
    PgUsers
        .set_suspended(&mut tx, bob.id, Suspension::Suspend)
        .await
        .expect("suspend Bob");
    tx.commit().await.expect("commit suspension");
    for uri in [PACKAGE, JOBS, PROJECT] {
        get(&api, uri)
            .await
            .assert_error(StatusCode::FORBIDDEN, "inactive_user");
    }
    api.close().await;
}
