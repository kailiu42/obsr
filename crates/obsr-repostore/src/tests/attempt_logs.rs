use std::fs;

use obsr_db::build::ReaperEpoch;
use obsr_db::source::packages::PackageRepository as _;
use obsr_db::source::projects::ProjectRepository as _;
use obsr_storage_client::routes::ATTEMPT_LOG_PATH;

use super::{
    ARCH, Body, BuildOutcome, CommitResponse, FIRST_LOG, Fixture, JobAttempt, JobLease,
    LeaderElector, Method, PACKAGE, PROJECT, PgBuildJobQueue, PgPackages, PgProjects,
    ProjectMetaChildren, ProjectMetaSpec, Prpa, REPO, REPO_URL, RPM_1, RPM_2, RepoLayout,
    RepositorySpec, Response, SECOND_LOG, SERVICE, StatusCode, VIEW_TIMEOUT, bytes,
    expire_build_job_lease, header, importer, resolve_target, send, settlement, timeout,
};

const FAILED_LOG: &[u8] = b"failed build\n";
const WORKER_META: &[u8] = b"0123456789abcdef0123456789abcdef  pkg\n";

pub(super) fn route(
    project: &str,
    repository: &str,
    arch: &str,
    package: &str,
    job: JobAttempt,
) -> String {
    ATTEMPT_LOG_PATH
        .replace("{project}", project)
        .replace("{repo}", repository)
        .replace("{arch}", arch)
        .replace("{package}", package)
        .replace("{job}", &job.id.to_string())
        .replace("{attempt}", &job.attempt.to_string())
}

fn attempt_path(lease: JobLease) -> String {
    route(PROJECT, REPO, ARCH, PACKAGE, lease.job)
}

async fn request(fixture: &Fixture, method: Method, path: &str, range: Option<&str>) -> Response {
    let header = range.map(|value| ("range", value));
    send(
        &fixture.app,
        method,
        path,
        SERVICE,
        header.as_slice(),
        Body::empty(),
    )
    .await
}

pub(super) async fn assert_absent(fixture: &Fixture, path: &str) {
    for (method, range) in [(Method::HEAD, None), (Method::GET, Some("bytes=0-0"))] {
        assert_eq!(
            request(fixture, method.clone(), path, range).await.status(),
            StatusCode::NOT_FOUND,
            "{method} {path}"
        );
    }
}

async fn assert_head(fixture: &Fixture, path: &str, size: usize) {
    let response = request(fixture, Method::HEAD, path, None).await;
    assert_eq!(response.status(), StatusCode::OK, "HEAD {path}");
    assert_eq!(response.headers()[header::CONTENT_LENGTH], size.to_string());
    assert!(bytes(response).await.is_empty());
}

async fn assert_range(fixture: &Fixture, path: &str, log: &[u8], start: usize, end: usize) {
    let range = format!("bytes={start}-{end}");
    let response = request(fixture, Method::GET, path, Some(&range)).await;
    assert_eq!(
        response.status(),
        StatusCode::PARTIAL_CONTENT,
        "{path}: {range}"
    );
    assert_eq!(
        response.headers()[header::CONTENT_RANGE],
        format!("bytes {start}-{end}/{}", log.len())
    );
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        (end - start + 1).to_string()
    );
    assert_eq!(bytes(response).await, &log[start..=end]);
}

pub(super) async fn assert_log(fixture: &Fixture, path: &str, log: &[u8]) {
    assert_head(fixture, path, log.len()).await;
    if !log.is_empty() {
        assert_range(fixture, path, log, 0, log.len() - 1).await;
    }
}

async fn assert_latest(fixture: &Fixture, select: &str, expected: &[u8]) {
    let response = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/_log?which={select}"))
        .await;
    assert_eq!(response.status(), StatusCode::OK, "which={select}");
    assert_eq!(bytes(response).await, expected);
}

#[tokio::test]
async fn logs_become_historical_only_on_import_and_keep_two_slots() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let first = fixture.schedule().await?;
    let first_path = attempt_path(first);
    assert_absent(&fixture, &first_path).await;
    let manifest = fixture
        .stage(
            first,
            &[
                ("payload.rpm", RPM_1),
                ("meta", WORKER_META),
                ("logfile", FIRST_LOG),
            ],
        )
        .await;
    assert_absent(&fixture, &first_path).await;
    assert_eq!(
        settlement(
            fixture
                .commit(first, BuildOutcome::Succeeded, manifest)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    let staged_path = format!("/v1/jobs/{}/{}/_log", first.job.id, first.job.attempt);
    assert_eq!(bytes(fixture.download(&staged_path).await).await, FIRST_LOG);
    assert_absent(&fixture, &first_path).await;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(
        fixture.download(&staged_path).await.status(),
        StatusCode::NOT_FOUND
    );
    let staged_tree = RepoLayout::job_attempt(first.job.id, first.job.attempt)?;
    assert!(!fixture.dir.path().join(staged_tree.as_str()).try_exists()?);
    assert_log(&fixture, &first_path, FIRST_LOG).await;

    let failed = fixture.schedule().await?;
    let failed_path = attempt_path(failed);
    let manifest = fixture.stage(failed, &[("logfile", FAILED_LOG)]).await;
    assert_eq!(
        settlement(fixture.commit(failed, BuildOutcome::Failed, manifest).await).await,
        CommitResponse::Accepted
    );
    assert_absent(&fixture, &failed_path).await;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_log(&fixture, &failed_path, FAILED_LOG).await;
    assert_log(&fixture, &first_path, FIRST_LOG).await;
    assert_latest(&fixture, "last", FAILED_LOG).await;
    assert_latest(&fixture, "succeeded", FIRST_LOG).await;

    let opened = request(&fixture, Method::GET, &failed_path, Some("bytes=0-5")).await;
    assert_eq!(opened.status(), StatusCode::PARTIAL_CONTENT);
    let newest = fixture.commit_rpm(RPM_2, SECOND_LOG).await?;
    assert!(timeout(VIEW_TIMEOUT, importer::import_package(&fixture.store.state)).await??);
    assert_absent(&fixture, &first_path).await;
    assert_absent(&fixture, &failed_path).await;
    assert_eq!(bytes(opened).await, &FAILED_LOG[..6]);
    let newest_path = attempt_path(newest);
    assert_log(&fixture, &newest_path, SECOND_LOG).await;
    assert_latest(&fixture, "last", SECOND_LOG).await;
    assert_latest(&fixture, "succeeded", SECOND_LOG).await;

    // A successful HEAD neither pins the log nor lets GET fall back to another view.
    let wiped = send(
        &fixture.app,
        Method::POST,
        &format!("{REPO_URL}/_wipe"),
        SERVICE,
        &[("content-type", "application/json")],
        serde_json::to_vec(&serde_json::json!({ "packages": [PACKAGE] }))?,
    )
    .await;
    assert_eq!(wiped.status(), StatusCode::OK);
    assert_absent(&fixture, &newest_path).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn ranges_are_exact_and_empty_is_distinct_from_missing() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let lease = fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let path = attempt_path(lease);
    let last = FIRST_LOG.len() - 1;
    for (start, end) in [(0, 2), (last - 1, last), (2, 2)] {
        assert_range(&fixture, &path, FIRST_LOG, start, end).await;
    }
    for range in [
        None,
        Some("bytes=0-"),
        Some("bytes=-1"),
        Some("bytes=0-0,2-2"),
        Some("bytes=2-1"),
        Some("bytes=0-one"),
        Some("items=0-1"),
        Some("bytes=0-18446744073709551616"),
        Some("bytes=0-18446744073709551615"),
    ] {
        assert_eq!(
            request(&fixture, Method::GET, &path, range).await.status(),
            StatusCode::BAD_REQUEST,
            "{range:?}"
        );
    }
    let repeated = send(
        &fixture.app,
        Method::GET,
        &path,
        SERVICE,
        &[("range", "bytes=0-0"), ("range", "bytes=1-1")],
        Body::empty(),
    )
    .await;
    assert_eq!(repeated.status(), StatusCode::BAD_REQUEST);
    let clipped = format!("bytes={last}-{}", last + 1);
    let past_end = format!("bytes={0}-{0}", last + 1);
    for range in [clipped.as_str(), past_end.as_str()] {
        assert_eq!(
            request(&fixture, Method::GET, &path, Some(range))
                .await
                .status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "{range}"
        );
    }
    let response = send(
        &fixture.app,
        Method::GET,
        &path,
        SERVICE,
        &[
            ("range", "bytes=2-2"),
            ("if-range", "\"stale\""),
            ("if-none-match", "*"),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes(response).await, &FIRST_LOG[2..=2]);

    let empty = fixture.commit_rpm(RPM_2, b"").await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let empty_path = attempt_path(empty);
    assert_head(&fixture, &empty_path, 0).await;
    assert_eq!(
        request(&fixture, Method::GET, &empty_path, Some("bytes=0-0"))
            .await
            .status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );

    let missing = fixture.schedule().await?;
    let files = fixture.stage(missing, &[("meta", WORKER_META)]).await;
    // The worker commit contract requires a logfile, even if it is empty.
    assert_eq!(
        fixture
            .commit(missing, BuildOutcome::Failed, files)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_absent(&fixture, &attempt_path(missing)).await;
    assert_head(&fixture, &empty_path, 0).await;
    assert_latest(&fixture, "last", b"").await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn retry_does_not_authorize_the_previous_attempt_of_the_same_job() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let stale = fixture.schedule().await?;
    fixture.stage(stale, &[("logfile", FIRST_LOG)]).await;
    assert!(expire_build_job_lease(fixture.db().pool(), stale.job.id).await?);
    let reaper = LeaderElector::new(fixture.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "repostore-test")
        .await?
        .expect("own reaper leadership");
    let queue = PgBuildJobQueue::new(fixture.db());
    assert_eq!(
        queue
            .reap(
                &ReaperEpoch {
                    epoch: reaper.epoch(),
                },
                &[stale],
            )
            .await?
            .len(),
        1
    );
    drop(reaper);
    let current = fixture.claim().await?;
    assert_eq!(current.job.id, stale.job.id);
    assert_ne!(current.job.attempt, stale.job.attempt);
    let files = fixture.stage(current, &[("logfile", SECOND_LOG)]).await;
    assert_eq!(
        settlement(fixture.commit(current, BuildOutcome::Failed, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_log(&fixture, &attempt_path(current), SECOND_LOG).await;
    assert_absent(&fixture, &attempt_path(stale)).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn attempts_are_bound_to_the_package_flavor_and_prpa() -> anyhow::Result<()> {
    const OTHER_PROJECT: &str = "Test:AttemptLog";
    const OTHER_PACKAGE: &str = "unrelated";
    const FLAVOR: &str = "pkg:extra";

    let mut fixture = Fixture::start().await?;
    let base = fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    fixture.package = FLAVOR.parse()?;
    let flavor = fixture.commit_rpm(RPM_1, SECOND_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);

    let prpa = Prpa::new(OTHER_PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
    let mut tx = fixture.db().pool().begin().await?;
    let project = PgProjects.create(&mut tx, prpa.project()).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: vec![],
                        architectures: vec![prpa.arch().clone()],
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    let package = PgPackages
        .create(&mut tx, project.id, &PACKAGE.parse()?)
        .await?;
    let target = resolve_target(&mut tx, &prpa).await?.expect("local target");
    tx.commit().await?;
    fixture.package = PACKAGE.parse()?;
    fixture.package_id = package.id;
    fixture.target = target;
    let other = fixture.commit_rpm(RPM_1, FAILED_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    for (project, package, job, log) in [
        (PROJECT, PACKAGE, base.job, FIRST_LOG),
        (PROJECT, FLAVOR, flavor.job, SECOND_LOG),
        (OTHER_PROJECT, PACKAGE, other.job, FAILED_LOG),
    ] {
        assert_log(&fixture, &route(project, REPO, ARCH, package, job), log).await;
    }
    for (project, package, job) in [
        (PROJECT, OTHER_PACKAGE, base.job),
        (PROJECT, FLAVOR, base.job),
        (PROJECT, PACKAGE, flavor.job),
        (OTHER_PROJECT, PACKAGE, base.job),
        (PROJECT, PACKAGE, other.job),
    ] {
        assert_absent(&fixture, &route(project, REPO, ARCH, package, job)).await;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn only_proven_logs_are_historical_and_storage_errors_are_not_hidden() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let successful = fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let unchanged = fixture.schedule().await?;
    let uploaded = b"worker's unchanged log\n";
    let files = fixture
        .stage(unchanged, &[("meta", WORKER_META), ("logfile", uploaded)])
        .await;
    assert_eq!(
        settlement(
            fixture
                .commit(unchanged, BuildOutcome::Unchanged, files)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_log(&fixture, &attempt_path(unchanged), uploaded).await;
    let latest = fixture
        .download(&format!("{REPO_URL}/{PACKAGE}/_log"))
        .await;
    assert_eq!(latest.status(), StatusCode::OK);
    let latest = bytes(latest).await;
    assert!(latest.starts_with(FIRST_LOG));
    assert!(std::str::from_utf8(&latest)?.contains("returned same result, skipped"));

    // Legacy success bytes and job markers alone must not authorize a historical read.
    let path = attempt_path(successful);
    let job = successful.job;
    let view = RepoLayout::package(
        fixture.target.repository_id,
        &fixture.target.arch,
        &fixture.package,
    )?;
    let archive = fixture
        .dir
        .path()
        .join(view.as_str())
        .join(format!("=attempt-logs/success/{}.{}", job.id, job.attempt));
    assert_log(&fixture, &path, FIRST_LOG).await;
    fs::remove_file(&archive)?;
    assert_latest(&fixture, "succeeded", FIRST_LOG).await;
    assert_absent(&fixture, &path).await;
    fs::create_dir(&archive)?;
    for (method, range) in [(Method::HEAD, None), (Method::GET, Some("bytes=0-0"))] {
        assert_eq!(
            request(&fixture, method, &path, range).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    assert_latest(&fixture, "succeeded", FIRST_LOG).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn the_first_read_repairs_interrupted_attempt_log_publication() -> anyhow::Result<()> {
    use importer::CrashPoint::{PackageExchanged, PgCommitted};

    let fixture = Fixture::start().await?;
    let mut previous = fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    for (point, rpm, log) in [
        (PgCommitted, RPM_2, SECOND_LOG),
        (PackageExchanged, RPM_1, FIRST_LOG),
    ] {
        let lease = fixture.commit_rpm(rpm, log).await?;
        importer::interrupt_import(&fixture.store.state, point).await?;
        let journal = fixture.journal_dir(lease)?;
        assert!(journal.join("prepared.json").is_file());
        let path = attempt_path(lease);
        timeout(VIEW_TIMEOUT, async {
            if matches!(point, PackageExchanged) {
                assert_range(&fixture, &path, log, 0, log.len() - 1).await;
            }
            assert_log(&fixture, &path, log).await;
        })
        .await?;
        assert!(
            !journal.try_exists()?,
            "read repaired the view but left {journal:?}"
        );
        assert_absent(&fixture, &attempt_path(previous)).await;
        previous = lease;
    }
    fixture.close().await;
    Ok(())
}
