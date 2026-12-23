#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/source.rs"]
pub mod support;
#[expect(
    dead_code,
    reason = "source revision helpers are unused in this replay"
)]
#[path = "support/upstream.rs"]
mod upstream;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::http::{Method, StatusCode, header};
use build_reads::FakeBuildReads;
use obsr_api::SseOptions;
use obsr_db::{
    build::{
        binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
        resolve_target,
    },
    source::{
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
        scm::{
            self,
            issues::{ScmSyncIssue, ScmSyncIssueCode, replace_sync_issues},
            queue::{PgScmQueue, finish},
        },
    },
};
use obsr_model::{
    types::{Attempt, JobId, PackageCode, Producer, Prpa, RepoStateCode},
    xml::{
        self, ApiStatus, BuildStatus, ResultList, WireValue,
        result::{RepositoryResult, ResultEntry},
        status::StatusItem,
    },
};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;
use tokio::{
    task::{JoinSet, yield_now},
    time::{advance, pause, resume, timeout},
};
use upstream::{Recording, assert_xml_eq, scenario_body};

const RESULTS: &str = "/build/Core/_result";
const WAIT: Duration = Duration::from_secs(10);
const ZERO: &str = "00000000000000000000000000000000";

async fn fixture(poll_interval: Duration) -> (Arc<SourceApi>, Arc<FakeBuildReads>) {
    let reads = Arc::new(FakeBuildReads::default());
    let api = SourceApi::configured(Some("http://repo.test"), |api, _| {
        api.with_build_reads(reads.clone())
            .with_sse_options(SseOptions {
                poll_interval,
                ..SseOptions::default()
            })
    })
    .await;
    api.call(
        Method::PUT,
        "/source/Core/_meta",
        Some(ADMIN),
        r#"<project>
  <sourceaccess><disable/></sourceaccess>
  <binarydownload><disable/></binarydownload>
  <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
  <repository name="backup"><arch>x86_64</arch></repository>
</project>"#,
    )
    .await
    .assert_ok();
    for package in ["pkg", "peer"] {
        api.call(
            Method::PUT,
            &format!("/source/Core/{package}/_meta"),
            Some(ADMIN),
            "<package/>",
        )
        .await
        .assert_ok();
    }
    (Arc::new(api), reads)
}

async fn close(api: Arc<SourceApi>) {
    Arc::into_inner(api)
        .expect("test requests joined")
        .close()
        .await;
}

fn status(package: &str, code: PackageCode) -> ResultEntry {
    ResultEntry::Status(BuildStatus {
        package: Some(package.parse().expect("fixture package")),
        code: Some(code),
        ..BuildStatus::default()
    })
}

fn target(repository: &str, arch: &str, entries: Vec<ResultEntry>) -> RepositoryResult {
    RepositoryResult {
        project: "Core".parse().expect("fixture project"),
        repository: repository.parse().expect("fixture repository"),
        arch: arch.parse().expect("fixture arch"),
        code: Some(RepoStateCode::Building),
        state: Some(RepoStateCode::Building),
        details: None,
        dirty: None,
        scm_sync: None,
        scm_info: None,
        entries,
    }
}

fn snapshot(results: Vec<RepositoryResult>) -> ResultList {
    ResultList {
        results,
        ..ResultList::default()
    }
}

fn polled_snapshot(pkg: PackageCode, peer: PackageCode) -> ResultList {
    snapshot(vec![target(
        "standard",
        "x86_64",
        vec![status("pkg", pkg), status("peer", peer)],
    )])
}

async fn response(api: &SourceApi, suffix: &str) -> TestResponse {
    api.call(Method::GET, &format!("{RESULTS}{suffix}"), Some(BOB), "")
        .await
}

async fn result(api: &SourceApi, suffix: &str) -> ResultList {
    let response = response(api, suffix).await;
    response.assert_backend_xml(StatusCode::OK, "buildresult.rng");
    xml::from_str(response.text()).expect("OBS result list")
}

fn statuses(target: &RepositoryResult) -> Vec<(&str, &str)> {
    target
        .entries
        .iter()
        .filter_map(|entry| {
            let ResultEntry::Status(status) = entry else {
                return None;
            };
            Some((
                status.package.as_ref()?.as_str(),
                status.code.as_ref()?.as_str(),
            ))
        })
        .collect()
}

fn assert_error(reply: &TestResponse, status: StatusCode, code: &str, message: &str) {
    reply.assert_error(status, code);
    let error: ApiStatus = xml::from_str(reply.text()).expect("OBS status");
    assert!(
        error
            .items
            .iter()
            .any(|item| matches!(item, StatusItem::Summary(text) if text.contains(message))),
        "{}",
        reply.text(),
    );
}

#[tokio::test]
async fn validates_access_and_query_before_returning_results() {
    let (api, reads) = fixture(Duration::from_secs(3)).await;
    reads.set_results(polled_snapshot(PackageCode::Building, PackageCode::Failed));
    let anonymous = api.call(Method::GET, RESULTS, None, "").await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    assert!(
        anonymous.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("challenge")
            .starts_with("Bearer ")
    );

    api.call(
        Method::PUT,
        "/source/Hidden/_meta",
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    for project in ["Hidden", "Missing"] {
        api.call(
            Method::GET,
            &format!("/build/{project}/_result?view=versrel"),
            Some(BOB),
            "",
        )
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    }

    for (suffix, error, message) in [
        ("?extra=1", "400", "unknown parameter 'extra'"),
        (
            "?oldstate=0&oldstate=1",
            "400",
            "duplicate parameter 'oldstate'",
        ),
        (
            "?lastbuild=1&lastbuild",
            "400",
            "duplicate parameter 'lastbuild'",
        ),
        (
            "?multibuild=true",
            "400",
            "invalid boolean parameter 'multibuild'",
        ),
        ("?oldstate=123", "invalid_parameter", "oldstate"),
        (
            "?locallink=",
            "400",
            "invalid boolean parameter 'locallink'",
        ),
        ("?view=versrel&view=info", "unsupported", "view 'info'"),
        ("?view=stats", "unsupported", "view 'stats'"),
    ] {
        let reply = response(&api, suffix).await;
        assert_error(&reply, StatusCode::BAD_REQUEST, error, message);
    }
    for (suffix, error, message) in [
        (
            "?repository=standard&repository=missing",
            "not_found",
            "unknown repository 'missing'",
        ),
        (
            "?package=ghost%3Adebug",
            "unknown_package",
            "unknown package 'ghost:debug'",
        ),
    ] {
        let reply = response(&api, suffix).await;
        assert_error(&reply, StatusCode::NOT_FOUND, error, message);
    }
    let visible = result(
        &api,
        "?package=pkg&repository=standard&arch=x86_64&locallink",
    )
    .await;
    assert_eq!(statuses(&visible.results[0]), [("pkg", "building")]);
    let empty = result(&api, "?repository=backup&arch=aarch64").await;
    assert!(empty.results.is_empty());
    assert_eq!(empty.state.expect("state").as_str(), ZERO);
    close(api).await;
}

#[tokio::test]
async fn projects_scm_on_result_targets_without_changing_source_directories() {
    const URL: &str = "https://git.example.invalid/core.git?subdir=sources&lfs=0#main";
    const SCM_ELEMENT: &str =
        "<scmsync>https://git.example.invalid/core.git?subdir=sources&amp;lfs=0#main</scmsync>";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    let (api, reads) = fixture(Duration::from_secs(3)).await;
    reads.set_results(snapshot(vec![
        target(
            "standard",
            "x86_64",
            vec![status("pkg", PackageCode::Succeeded)],
        ),
        target(
            "backup",
            "x86_64",
            vec![status("pkg", PackageCode::Succeeded)],
        ),
    ]));
    let suffix = "?view=summary";
    let directory = api.call(Method::GET, "/source/Core", Some(BOB), "").await;
    directory.assert_api_wire_xml(StatusCode::OK);
    let pool = api.db().pool();
    let mut tx = pool.begin().await.expect("register package source");
    let project = PgProjects
        .get_by_name(&mut tx, &"Core".parse().expect("project name"))
        .await
        .expect("read project")
        .expect("Core")
        .id;
    let package = PgPackages
        .get_by_name(&mut tx, project, &"pkg".parse().expect("package name"))
        .await
        .expect("read package")
        .expect("pkg")
        .id;
    let package_source = scm::set_source(
        &mut tx,
        project,
        Some(package),
        &"https://git.example.invalid/package.git#main"
            .parse()
            .expect("package SCM URL"),
    )
    .await
    .expect("set package source");
    tx.commit().await.expect("commit package registration");
    let absent = response(&api, suffix).await;
    absent.assert_backend_xml(StatusCode::OK, "buildresult.rng");
    assert!(!absent.text().contains("scmsync"));
    assert!(!absent.text().contains("scminfo"));
    let result_without_scm: ResultList = xml::from_str(absent.text()).expect("ordinary result");

    let mut tx = pool.begin().await.expect("register project source");
    let project_source = scm::set_source(
        &mut tx,
        project,
        None,
        &URL.parse().expect("project SCM URL"),
    )
    .await
    .expect("set project source");
    tx.commit().await.expect("commit project registration");
    // The upstream result serializer emits these children, but the published
    // buildresult.rng does not describe them.
    let pending = response(&api, suffix).await;
    pending.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(pending.text().matches(SCM_ELEMENT).count(), 2);
    assert!(!pending.text().contains("scminfo"));

    let claims = PgScmQueue::new(api.db())
        .claim(2, Duration::from_secs(60), "result-test")
        .await
        .expect("claim fixture registrations");
    let project_claim = claims
        .iter()
        .find(|claim| claim.id == project_source)
        .expect("project source claim");
    let package_claim = claims
        .iter()
        .find(|claim| claim.id == package_source)
        .expect("package source claim");
    let mut tx = pool.begin().await.expect("settle project source");
    PgProjects
        .lock(&mut tx, project)
        .await
        .expect("lock synchronized project");
    replace_sync_issues(
        &mut tx,
        project_claim,
        &[ScmSyncIssue::new("<unmatched&>", ScmSyncIssueCode::InvalidName).expect("invalid name")],
    )
    .await
    .expect("record unmatched issue");
    replace_sync_issues(
        &mut tx,
        package_claim,
        &[ScmSyncIssue::new("pkg", ScmSyncIssueCode::InvalidLink).expect("package issue")],
    )
    .await
    .expect("record package issue");
    finish(&mut tx, project_claim, &COMMIT.parse().expect("commit SHA"))
        .await
        .expect("finish project synchronization");
    tx.commit().await.expect("persist synchronization result");
    let synced = response(&api, suffix).await;
    synced.assert_backend_wire_xml(StatusCode::OK);
    for diagnostic in ["unmatched", "invalid package link", "/SERVICE"] {
        assert!(!synced.text().contains(diagnostic));
    }
    let mut actual: ResultList = xml::from_str(synced.text()).expect("result with SCM information");
    for target in &mut actual.results {
        assert_eq!(target.scm_sync.take().as_deref(), Some(URL));
        assert_eq!(target.scm_info.take().as_deref(), Some(COMMIT));
    }
    assert_eq!(actual, result_without_scm);
    let directory_after = api.call(Method::GET, "/source/Core", Some(BOB), "").await;
    directory_after.assert_api_wire_xml(StatusCode::OK);
    assert_eq!(directory_after.body, directory.body);
    close(api).await;
}

#[tokio::test]
async fn selects_targets_packages_and_flavors_for_current_and_last_builds() {
    let (api, reads) = fixture(Duration::from_secs(3)).await;
    let current = snapshot(vec![
        target(
            "standard",
            "x86_64",
            vec![
                status("pkg", PackageCode::Scheduled),
                status("pkg:debug", PackageCode::Failed),
                status("peer", PackageCode::Succeeded),
            ],
        ),
        target(
            "standard",
            "aarch64",
            vec![
                status("pkg:arm", PackageCode::Succeeded),
                status("pkg:debug", PackageCode::Broken),
            ],
        ),
        target(
            "backup",
            "x86_64",
            vec![status("pkg:backup", PackageCode::Succeeded)],
        ),
    ]);
    reads.set_results(current);
    let multiple = result(
        &api,
        "?repository=standard&repository=backup&arch=x86_64&arch=i586&package=pkg&package=peer&code=failed&code=succeeded&multibuild=1&view=versrel",
    )
    .await;
    let queries = reads.queries();
    let [discovery] = queries.as_slice() else {
        panic!("expected one current-status discovery query");
    };
    assert!(
        discovery.versrel,
        "current multibuild discovery needs versrel"
    );
    assert_eq!(multiple.results.len(), 2);
    assert_eq!(multiple.results[0].repository.as_str(), "standard");
    assert_eq!(
        statuses(&multiple.results[0]),
        [("peer", "succeeded"), ("pkg:debug", "failed")]
    );
    assert_eq!(multiple.results[1].repository.as_str(), "backup");
    assert_eq!(
        statuses(&multiple.results[1]),
        [("pkg:backup", "succeeded")]
    );

    let exact = result(&api, "?arch=aarch64&package=pkg:arm&multibuild=0").await;
    assert_eq!(statuses(&exact.results[0]), [("pkg:arm", "succeeded")]);
    let unknown = result(&api, "?arch=aarch64&package=peer&multibuild").await;
    assert_eq!(statuses(&unknown.results[0]), [("peer", "unknown")]);

    reads.set_lastbuild(snapshot(vec![
        target(
            "standard",
            "x86_64",
            vec![
                status("pkg", PackageCode::Failed),
                status("pkg:debug", PackageCode::Succeeded),
                status("pkg:arm", PackageCode::Failed),
            ],
        ),
        target(
            "standard",
            "aarch64",
            vec![
                status("pkg", PackageCode::Succeeded),
                status("pkg:arm", PackageCode::Failed),
                status("pkg:debug", PackageCode::Succeeded),
            ],
        ),
    ]));
    let last = result(
        &api,
        "?repository=standard&package=pkg&multibuild=1&lastbuild=1&view=versrel",
    )
    .await;
    let queries = reads.queries();
    let [.., discovery, first_target, second_target] = queries.as_slice() else {
        panic!("expected multibuild discovery and two lastbuild queries");
    };
    assert!(
        discovery.versrel && !discovery.lastbuild,
        "lastbuild still discovers flavors from current status with versrel"
    );
    for query in [first_target, second_target] {
        assert!(
            query.lastbuild && query.versrel,
            "lastbuild query: {query:?}"
        );
    }
    assert_eq!(
        statuses(&last.results[0]),
        [("pkg", "failed"), ("pkg:debug", "succeeded")]
    );
    assert_eq!(
        statuses(&last.results[1]),
        [
            ("pkg", "succeeded"),
            ("pkg:arm", "failed"),
            ("pkg:debug", "succeeded")
        ]
    );
    close(api).await;
}

#[tokio::test]
async fn combines_summary_and_binarylist_without_emitting_unrequested_statuses() {
    let (api, reads) = fixture(Duration::from_secs(3)).await;
    reads.set_results(snapshot(vec![target(
        "standard",
        "x86_64",
        vec![
            status("pkg", PackageCode::Succeeded),
            status("pkg:backup", PackageCode::Failed),
            status("pkg:broken", PackageCode::Broken),
            status("pkg:build", PackageCode::Building),
            status("pkg:disabled", PackageCode::Disabled),
            status("pkg:failed", PackageCode::Failed),
            status("pkg:scheduled", PackageCode::Scheduled),
            status("pkg:unresolvable", PackageCode::Unresolvable),
            status("peer", PackageCode::Succeeded),
        ],
    )]));
    let prpa: Prpa = "Core/standard/x86_64".parse().expect("fixture target");
    let producer = Producer::Package("pkg".parse().expect("fixture package"));
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("begin binary indexing");
    let build_target = resolve_target(&mut tx, &prpa)
        .await
        .expect("target lookup")
        .expect("configured target");
    PgBinaries
        .replace_package_results(
            &mut tx,
            &build_target,
            &producer,
            &[BinaryFile {
                filename: "_statistics".parse().expect("file name"),
                kind: BinaryKind::Other,
                sha256: "01".repeat(32).parse().expect("valid SHA-256"),
                size: 4_294_967_297,
                mtime: OffsetDateTime::from_unix_timestamp(1_701_234_567).expect("valid mtime"),
                origin: BinaryOrigin::Job {
                    id: JobId::new(11),
                    attempt: Attempt::new(2),
                },
            }],
            None,
        )
        .await
        .expect("index binary files");
    let files = PgBinaries
        .list_package(&mut tx, &build_target, &producer)
        .await
        .expect("read indexed files");
    tx.commit().await.expect("commit binary index");
    reads.set_binaries(prpa, "pkg".parse().expect("fixture package"), files);

    let summary_only = result(&api, "?view=summary").await;
    let status_only = result(&api, "?view=status").await;
    assert_eq!(summary_only.state, status_only.state);
    let [ResultEntry::Summary(summary)] = summary_only.results[0].entries.as_slice() else {
        panic!("expected summary without statuses");
    };
    assert_eq!(
        summary
            .counts
            .iter()
            .map(|count| (count.code.as_str(), count.count))
            .collect::<Vec<_>>(),
        [
            ("succeeded", 2),
            ("failed", 2),
            ("unresolvable", 1),
            ("broken", 1),
            ("scheduled", 1),
            ("building", 1),
            ("disabled", 1)
        ]
    );
    assert_eq!(result(&api, "?view=versrel").await, status_only);
    let versrel_summary = result(&api, "?view=versrel&view=summary").await;
    assert_eq!(
        statuses(&versrel_summary.results[0]),
        statuses(&status_only.results[0])
    );
    assert!(matches!(
        versrel_summary.results[0].entries.last(),
        Some(ResultEntry::Summary(actual)) if actual == summary
    ));
    let path = "?package=pkg&view=binarylist&view=summary&view=binarylist";
    let combined = result(&api, path).await;
    let [
        ResultEntry::BinaryList(binaries),
        ResultEntry::Summary(summary),
    ] = combined.results[0].entries.as_slice()
    else {
        panic!("expected one binary list and one summary");
    };
    assert_eq!(
        binaries.package.as_ref().expect("package name").as_str(),
        "pkg"
    );
    let [file] = binaries.binaries.as_slice() else {
        panic!("expected the indexed artifact");
    };
    assert_eq!(file.filename.as_str(), "_statistics");
    assert_eq!(file.size, Some(WireValue::Value(4_294_967_297)));
    assert_eq!(file.mtime, Some(WireValue::Value(1_701_234_567)));
    assert_eq!(file.md5, None);
    assert_eq!(summary.counts[0].count, 1);
    let with_status = result(&api, &format!("{path}&view=status")).await;
    assert_eq!(statuses(&with_status.results[0]), [("pkg", "succeeded")]);
    assert_eq!(combined.state, with_status.state);
    assert_eq!(combined.state, result(&api, path).await.state);
    close(api).await;
}

#[tokio::test]
async fn replays_upstream_build_results() {
    const SUITE: &str = "build-results";
    const PROJECT: &str = "home:alice:compat-build-results";

    let recording = Recording::load(SUITE);
    let steps = &recording.steps[..6];
    let bodies: [_; 6] = std::array::from_fn(|index| recording.body(index, &steps[index]));
    let snapshot = |index: usize| {
        let body = std::str::from_utf8(&bodies[index]).expect("UTF-8 upstream results");
        let mut list: ResultList = xml::from_str(body).expect("upstream result list");
        list.state = None;
        list
    };
    let reads = Arc::new(FakeBuildReads::default());
    reads.set_results(snapshot(0));
    reads.set_lastbuild(snapshot(4));
    let api = SourceApi::configured(Some("http://repo.test"), |api, _| {
        api.with_build_reads(reads)
    })
    .await;
    for (path, file) in [
        ("/_meta", "project.xml"),
        ("/broken/_meta", "broken.xml"),
        ("/disabled/_meta", "disabled.xml"),
        ("/excluded/_meta", "excluded.xml"),
        ("/unresolvable/_meta", "unresolvable.xml"),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/{PROJECT}{path}"),
            Some(ALICE),
            scenario_body(SUITE, file),
        )
        .await
        .assert_ok();
    }

    for (step, body) in steps.iter().zip(&bodies) {
        let context = format!("p1/{SUITE}/{}", step.name);
        assert_eq!(step.identity, "alice", "{context}: replay identity");
        let method = step.method.parse().expect("recorded HTTP method");
        let response = api.call(method, &step.path, Some(ALICE), "").await;
        response.assert_status(StatusCode::from_u16(step.status).expect("recorded HTTP status"));
        assert_eq!(
            response.headers[header::CONTENT_TYPE],
            step.media_type.as_str(),
            "{context}: content type"
        );
        assert_xml_eq(&response.body, body, &[], &[], &context);
    }

    api.close().await;
}

// Before pausing time, wait for every request's read after its last PG access.
// Advancing Tokio time also advances sqlx's connection acquisition timeout.
async fn wait_for_reads(reads: &FakeBuildReads, expected: usize) {
    // Stay runnable so a paused test clock advances only when the test asks.
    let deadline = Instant::now() + WAIT;
    while reads.status_calls() < expected {
        assert!(
            Instant::now() < deadline,
            "requests did not reach the result wait"
        );
        yield_now().await;
    }
}

#[tokio::test]
async fn oldstate_ignores_unselected_changes_and_metadata_but_wakes_for_code() {
    let poll_interval = Duration::from_secs(1);
    let tick = poll_interval + Duration::from_millis(10);
    let (api, reads) = fixture(poll_interval).await;
    reads.set_results(polled_snapshot(PackageCode::Building, PackageCode::Failed));
    let base = "?package=pkg";
    let before = result(&api, base).await;
    let oldstate = before.state.as_ref().expect("state");

    // A nonmatching cursor returns without starting a wait.
    let stale = timeout(WAIT, result(&api, &format!("{base}&oldstate={ZERO}")))
        .await
        .expect("stale cursor returns current results");
    assert_eq!(stale.state, before.state);

    let initial_reads = reads.status_calls();
    let poll = tokio::spawn({
        let api = api.clone();
        let path = format!("{base}&oldstate={oldstate}");
        async move { result(&api, &path).await }
    });
    wait_for_reads(&reads, initial_reads + 3).await;
    pause();
    let reads_before_update = reads.status_calls();
    reads.set_results(polled_snapshot(
        PackageCode::Building,
        PackageCode::Succeeded,
    ));
    advance(tick).await;
    wait_for_reads(&reads, reads_before_update + 2).await;
    assert!(
        !poll.is_finished(),
        "unselected package changed the response"
    );

    let with_metadata = |code| {
        let mut list = polled_snapshot(code, PackageCode::Succeeded);
        let target = &mut list.results[0];
        target.dirty = Some(true);
        let ResultEntry::Status(status) = &mut target.entries[0] else {
            panic!("expected selected package status");
        };
        status.details.push("updated details".to_owned());
        list
    };
    let reads_before_update = reads.status_calls();
    reads.set_results(with_metadata(PackageCode::Building));
    advance(tick).await;
    wait_for_reads(&reads, reads_before_update + 2).await;
    assert!(!poll.is_finished(), "details or dirty flag woke oldstate");

    reads.set_results(with_metadata(PackageCode::Succeeded));
    advance(tick).await;
    resume();
    let after = timeout(WAIT, poll)
        .await
        .expect("code change wakes oldstate")
        .expect("request succeeds");
    assert_ne!(after.state, before.state);
    let target = &after.results[0];
    assert_eq!(statuses(target), [("pkg", "succeeded")]);
    assert_eq!(target.dirty, Some(true));
    assert!(matches!(
        target.entries.as_slice(),
        [ResultEntry::Status(status)] if status.details == ["updated details"]
    ));
    close(api).await;
}

#[tokio::test]
async fn oldstate_limits_waiters_to_replica_slots() {
    const SLOTS: usize = 256;
    let (api, reads) = fixture(Duration::from_secs(60)).await;
    reads.set_results(polled_snapshot(PackageCode::Building, PackageCode::Failed));
    let before = result(&api, "").await;
    let path = format!("?oldstate={}", before.state.as_ref().expect("state"));
    let start = reads.status_calls();
    let mut waiters = JoinSet::new();
    for _ in 0..SLOTS {
        let api = api.clone();
        let path = path.clone();
        waiters.spawn(async move { response(&api, &path).await });
    }
    // Every admitted waiter reads before matching its cursor and after
    // subscribing; the project hub loads one shared initial snapshot.
    wait_for_reads(&reads, start + 2 * SLOTS + 1).await;
    assert!(waiters.try_join_next().is_none(), "a waiter returned early");
    let excess = timeout(WAIT, result(&api, &path))
        .await
        .expect("request beyond the replica limit returns immediately");
    assert_eq!(excess, before);
    waiters.shutdown().await;
    close(api).await;
}

#[tokio::test]
async fn oldstate_times_out_with_original_result() {
    let (api, reads) = fixture(Duration::from_secs(60)).await;
    reads.set_results(polled_snapshot(PackageCode::Building, PackageCode::Failed));
    let before = result(&api, "").await;
    let path = format!("?oldstate={}", before.state.as_ref().expect("state"));
    let start = reads.status_calls();
    let poll = tokio::spawn({
        let api = api.clone();
        async move { result(&api, &path).await }
    });
    // A fresh hub means three reads: initial render, hub snapshot, then
    // the post-subscription render after rechecking project access.
    wait_for_reads(&reads, start + 3).await;
    for _ in 0..3 {
        yield_now().await;
    }
    assert_eq!(reads.status_calls(), start + 3, "unexpected oldstate reads");
    pause();
    advance(Duration::from_secs(54)).await;
    assert!(
        !poll.is_finished(),
        "unchanged result returned before 55 seconds"
    );
    advance(Duration::from_secs(1)).await;
    let timed_out = timeout(Duration::from_millis(100), poll)
        .await
        .expect("wait expires at 55 seconds")
        .expect("request succeeds");
    resume();
    assert_eq!(timed_out, before);
    close(api).await;
}
