use obsr_db::build::meta::{BuildMeta, StoredBuildMeta};
use obsr_db::build::success_meta::{
    PgSuccessMeta, StoredSuccessMeta, SuccessMeta, SuccessMetaRepository as _,
};

use super::*;

const JOB_SRC: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WORKER_META: &str = "0123456789abcdef0123456789abcdef  pkg\n";
const SUCCESS_JOB_META: &str = concat!(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  pkg\n",
    "fedcba9876543210fedcba9876543210  dependency/succeeded\n",
);
const UNCHANGED_JOB_META: &str = concat!(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  pkg\n",
    "fedcba9876543210fedcba9876543210  dependency/unchanged\n",
);
const FAILED_JOB_META: &str = concat!(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  pkg\n",
    "fedcba9876543210fedcba9876543210  dependency/failed\n",
);

async fn records(
    fixture: &Fixture,
) -> anyhow::Result<(Option<StoredBuildMeta>, Option<StoredSuccessMeta>)> {
    let mut conn = fixture.db().pool().acquire().await?;
    let last = PgBuildMeta
        .get(&mut conn, &fixture.target, &fixture.package)
        .await?;
    let mut successes = PgSuccessMeta
        .get_many(
            &mut conn,
            &fixture.target,
            std::slice::from_ref(&fixture.package),
        )
        .await?;
    Ok((last, successes.remove(&fixture.package)))
}

fn assert_inline(
    last: &BuildMeta,
    lease: JobLease,
    text: &str,
    srcmd5: &str,
    is_fake: bool,
    failures: u32,
) {
    assert!(
        matches!(&last.contents, BuildMetaContents::Inline(actual) if actual == text),
        "job {} should have imported {text:?}, got {:?}",
        lease.job.id,
        last.contents,
    );
    assert_eq!(last.meta_md5, meta_md5(text));
    assert_eq!(last.srcmd5.as_str(), srcmd5);
    assert_eq!(last.is_fake, is_fake);
    assert_eq!(last.consecutive_failures, failures);
    assert_eq!(last.job_id, lease.job.id);
    assert_eq!(last.job_attempt, lease.job.attempt);
}

fn assert_success_matches(last: &BuildMeta, success: &SuccessMeta) {
    assert_eq!(success.contents, last.contents);
    assert_eq!(success.meta_md5, last.meta_md5);
    assert_eq!(success.srcmd5, last.srcmd5);
    assert_eq!(success.job_id, last.job_id);
    assert_eq!(success.job_attempt, last.job_attempt);
}

async fn submit(
    fixture: &Fixture,
    lease: JobLease,
    outcome: BuildOutcome,
    files: Vec<CommitFile>,
) -> anyhow::Result<()> {
    assert_eq!(
        settlement(fixture.commit(lease, outcome, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    Ok(())
}

async fn generate_requirements(fixture: &Fixture, lease: JobLease) -> anyhow::Result<()> {
    let files = fixture
        .stage(
            lease,
            &[
                ("_generated_buildreqs", b"BuildRequires: demo\n".as_slice()),
                ("logfile", b"requirements\n"),
                ("meta", WORKER_META.as_bytes()),
            ],
        )
        .await;
    submit(fixture, lease, BuildOutcome::GenBuildReqs, files).await?;
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    Ok(())
}

async fn assert_response(response: Response, text: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.headers()[header::ETAG],
        format!("\"{}\"", meta_md5(text))
    );
    assert_eq!(bytes(response).await, text.as_bytes());
}

async fn assert_error(response: Response, status: StatusCode, code: &str) -> anyhow::Result<()> {
    assert_eq!(response.status(), status);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(response).await)?["error"],
        code
    );
    Ok(())
}

#[tokio::test]
async fn job_metadata_drives_import_outcomes_and_preserves_the_last_success() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let lease = fixture.schedule_with_meta(SUCCESS_JOB_META).await?;
    let files = fixture.stage_rpm(lease, RPM_1).await;
    submit(&fixture, lease, BuildOutcome::Succeeded, files).await?;
    let (last, success) = records(&fixture).await?;
    let last = last.expect("metadata from the successful job");
    let success = success.expect("last successful metadata");
    assert_inline(&last.metadata, lease, SUCCESS_JOB_META, JOB_SRC, false, 0);
    assert_success_matches(&last.metadata, &success.metadata);

    // The success metadata's source token differed from the worker's token.
    // A malformed worker token must also be diagnostic only.
    let unchanged = fixture.schedule_with_meta(UNCHANGED_JOB_META).await?;
    let files = fixture
        .stage(
            unchanged,
            &[("meta", b"not-a-checksum\n"), ("logfile", b"unchanged\n")],
        )
        .await;
    submit(&fixture, unchanged, BuildOutcome::Unchanged, files).await?;
    let (last, stored_success) = records(&fixture).await?;
    assert_inline(
        &last.expect("metadata from the unchanged job").metadata,
        unchanged,
        UNCHANGED_JOB_META,
        JOB_SRC,
        false,
        0,
    );
    assert_eq!(stored_success.as_ref(), Some(&success));

    let failed = fixture.schedule_with_meta(FAILED_JOB_META).await?;
    let files = fixture
        .stage(
            failed,
            &[("meta", WORKER_META.as_bytes()), ("logfile", b"failed\n")],
        )
        .await;
    submit(&fixture, failed, BuildOutcome::Failed, files).await?;
    let (last, stored_success) = records(&fixture).await?;
    assert_inline(
        &last.expect("metadata from the failed job").metadata,
        failed,
        FAILED_JOB_META,
        JOB_SRC,
        false,
        1,
    );
    assert_eq!(stored_success.as_ref(), Some(&success));

    let failed_without_meta = fixture.schedule_with_meta(FAILED_JOB_META).await?;
    let files = fixture
        .stage(failed_without_meta, &[("logfile", b"failed\n")])
        .await;
    submit(&fixture, failed_without_meta, BuildOutcome::Failed, files).await?;
    let before_requirements = records(&fixture).await?;
    let fake = format!("{VERIFY}  {PACKAGE}\nfake to detect source changes...  fake\n");
    assert_inline(
        &before_requirements
            .0
            .as_ref()
            .expect("fake metadata")
            .metadata,
        failed_without_meta,
        &fake,
        VERIFY,
        true,
        2,
    );
    assert_eq!(before_requirements.1.as_ref(), Some(&success));

    let requirements = fixture.schedule_with_meta(SUCCESS_JOB_META).await?;
    generate_requirements(&fixture, requirements).await?;
    assert_eq!(records(&fixture).await?, before_requirements);

    assert_response(
        fixture
            .download(&format!("{REPO_URL}/_meta/{PACKAGE}"))
            .await,
        &fake,
    )
    .await;
    assert_response(
        fixture
            .download(&format!("{REPO_URL}/_meta/{PACKAGE}?kind=success"))
            .await,
        SUCCESS_JOB_META,
    )
    .await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_job_meta_and_missing_worker_meta_fail_import() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let invalid = fixture.schedule_with_meta("not-a-checksum  pkg\n").await?;
    let files = fixture.stage_rpm(invalid, RPM_1).await;
    submit(&fixture, invalid, BuildOutcome::Succeeded, files).await?;
    assert_eq!(fixture.state(invalid).await?, BuildJobState::Failed);
    let reason: String = sqlx::query_scalar("SELECT failure_reason FROM build_jobs WHERE id = $1")
        .bind(invalid.job.id.get())
        .fetch_one(fixture.db().pool())
        .await?;
    assert_eq!(reason, "job metadata has no valid source checksum");
    assert_eq!(records(&fixture).await?, (None, None));

    let missing = fixture.schedule_with_meta(SUCCESS_JOB_META).await?;
    let files = fixture
        .stage(missing, &[("logfile", b"worker claimed success\n")])
        .await;
    submit(&fixture, missing, BuildOutcome::Succeeded, files).await?;
    assert_eq!(fixture.state(missing).await?, BuildJobState::Failed);
    assert_eq!(records(&fixture).await?, (None, None));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn legacy_imports_use_worker_or_fake_metadata() -> anyhow::Result<()> {
    const RETRY_WORKER_META: &str = "fedcba9876543210fedcba9876543210  pkg\n";

    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    fixture.make_legacy(lease.job.id).await?;
    let files = fixture.stage_rpm(lease, RPM_1).await;
    submit(&fixture, lease, BuildOutcome::Succeeded, files).await?;
    let (last, success) = records(&fixture).await?;
    let last = last.expect("last worker metadata");
    let success = success.expect("successful worker metadata");
    assert_inline(&last.metadata, lease, WORKER_META, SRC, false, 0);
    assert_success_matches(&last.metadata, &success.metadata);

    for (outcome, failures) in [(BuildOutcome::Unchanged, 0), (BuildOutcome::Failed, 1)] {
        let retry = fixture.schedule().await?;
        fixture.make_legacy(retry.job.id).await?;
        let files = fixture
            .stage(
                retry,
                &[
                    ("meta", RETRY_WORKER_META.as_bytes()),
                    ("logfile", b"retry\n"),
                ],
            )
            .await;
        submit(&fixture, retry, outcome, files).await?;
        let (last, stored_success) = records(&fixture).await?;
        assert_inline(
            &last.expect("legacy retry metadata").metadata,
            retry,
            RETRY_WORKER_META,
            VERIFY,
            false,
            failures,
        );
        assert_eq!(stored_success.as_ref(), Some(&success));
    }

    let fake_job = fixture.schedule().await?;
    fixture.make_legacy(fake_job.job.id).await?;
    let files = fixture.stage(fake_job, &[("logfile", b"failed\n")]).await;
    submit(&fixture, fake_job, BuildOutcome::Failed, files).await?;
    let before_requirements = records(&fixture).await?;
    let fake = format!("{VERIFY}  {PACKAGE}\nfake to detect source changes...  fake\n");
    assert_inline(
        &before_requirements
            .0
            .as_ref()
            .expect("legacy fake metadata")
            .metadata,
        fake_job,
        &fake,
        VERIFY,
        true,
        2,
    );
    assert_eq!(before_requirements.1.as_ref(), Some(&success));

    let requirements = fixture.schedule().await?;
    fixture.make_legacy(requirements.job.id).await?;
    generate_requirements(&fixture, requirements).await?;
    assert_eq!(records(&fixture).await?, before_requirements);

    let large_job = fixture.schedule().await?;
    fixture.make_legacy(large_job.job.id).await?;
    let mut worker = large_meta(SRC, "legacy");
    worker.push('\n'); // The streaming checksum must omit one LF, not both.
    let worker = Bytes::from(worker);
    let text = std::str::from_utf8(&worker)?;
    let mut files = fixture
        .stage(
            large_job,
            &[("payload.rpm", RPM_2), ("logfile", b"legacy success\n")],
        )
        .await;
    files.push(file("meta", &worker));
    let token = capability(large_job, 0, 0);
    let upload = patch(
        &fixture.app,
        &upload_path(large_job, "meta"),
        token.as_str(),
        "0",
        worker.clone(),
    )
    .await;
    assert_eq!(upload.status(), StatusCode::NO_CONTENT);
    submit(&fixture, large_job, BuildOutcome::Succeeded, files).await?;
    let (last, success) = records(&fixture).await?;
    let last = last.expect("large worker metadata").metadata;
    assert_eq!(
        last.contents,
        BuildMetaContents::OnVolume {
            size: worker.len() as u64
        }
    );
    assert_eq!(last.meta_md5, meta_md5(text));
    assert_eq!(last.srcmd5.as_str(), SRC);
    assert_eq!(last.job_id, large_job.job.id);
    assert!(!last.is_fake);
    assert_eq!(last.consecutive_failures, 0);
    assert_success_matches(
        &last,
        &success.expect("successful large worker metadata").metadata,
    );
    for kind in ["last", "success"] {
        let response = fixture
            .download(&format!("{REPO_URL}/_meta/{PACKAGE}?kind={kind}"))
            .await;
        assert_response(response, text).await;
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn volume_metadata_streams_and_preserves_last_success() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let text = large_meta(JOB_SRC, "scheduled");
    let lease = fixture.schedule_with_meta(&text).await?;
    let files = fixture.stage_rpm(lease, RPM_1).await;
    submit(&fixture, lease, BuildOutcome::Succeeded, files).await?;
    let (last, success) = records(&fixture).await?;
    let last = last.expect("large job metadata").metadata;
    let success = success.expect("successful large job metadata");
    assert_eq!(
        last.contents,
        BuildMetaContents::OnVolume {
            size: text.len() as u64
        }
    );
    assert_eq!(last.meta_md5, meta_md5(&text));
    assert_eq!(last.srcmd5.as_str(), JOB_SRC);
    assert_success_matches(&last, &success.metadata);

    let (id, arch, pkg) = (
        fixture.target.repository_id,
        &fixture.target.arch,
        &fixture.package,
    );
    let last_path = fixture
        .dir
        .path()
        .join(RepoLayout::meta(id, arch, pkg)?.as_str());
    let success_path = fixture
        .dir
        .path()
        .join(RepoLayout::success_meta(id, arch, pkg)?.as_str());
    assert_eq!(std::fs::read_to_string(&last_path)?, text);
    assert_eq!(std::fs::read_to_string(&success_path)?, text);
    let etag = format!("\"{}\"", meta_md5(&text));
    for kind in ["last", "success"] {
        let path = format!("{REPO_URL}/_meta/{PACKAGE}?kind={kind}");
        assert_response(fixture.download(&path).await, &text).await;
        let cached = send(
            &fixture.app,
            Method::GET,
            &path,
            SERVICE,
            &[("if-none-match", &etag)],
            Body::empty(),
        )
        .await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()[header::ETAG], etag);
        assert!(bytes(cached).await.is_empty());
    }

    let last_url = format!("{REPO_URL}/_meta/{PACKAGE}");
    let in_flight = fixture.download(&last_url).await;
    let failed = fixture.schedule_with_meta(FAILED_JOB_META).await?;
    let files = fixture
        .stage(
            failed,
            &[("meta", WORKER_META.as_bytes()), ("logfile", b"failed\n")],
        )
        .await;
    timeout(
        VIEW_TIMEOUT,
        submit(&fixture, failed, BuildOutcome::Failed, files),
    )
    .await??;
    // The old response keeps its open file, not the publication lock.
    assert_response(in_flight, &text).await;
    let (last, stored_success) = records(&fixture).await?;
    assert_inline(
        &last.expect("inline failure metadata").metadata,
        failed,
        FAILED_JOB_META,
        JOB_SRC,
        false,
        1,
    );
    assert_eq!(stored_success.as_ref(), Some(&success));
    assert!(!last_path.exists());
    assert_eq!(std::fs::read_to_string(&success_path)?, text);
    let updated = send(
        &fixture.app,
        Method::GET,
        &last_url,
        SERVICE,
        &[("if-none-match", &etag)],
        Body::empty(),
    )
    .await;
    assert_response(updated, FAILED_JOB_META).await;

    let path = format!("{REPO_URL}/_meta/{PACKAGE}?kind=success");
    assert_response(fixture.download(&path).await, &text).await;
    std::fs::remove_file(&success_path)?;
    assert_error(
        fixture.download(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "view_unavailable",
    )
    .await?;
    std::fs::write(&success_path, b"short")?;
    assert_error(
        fixture.download(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "view_unavailable",
    )
    .await?;

    let replaced = fixture.schedule_with_meta(SUCCESS_JOB_META).await?;
    let files = fixture.stage_rpm(replaced, RPM_2).await;
    submit(&fixture, replaced, BuildOutcome::Succeeded, files).await?;
    assert!(!success_path.exists());
    assert_response(fixture.download(&path).await, SUCCESS_JOB_META).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn metadata_route_reports_bad_queries_missing_records_shards_and_worker_access()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let path = format!("{REPO_URL}/_meta/{PACKAGE}");
    for (url, status, code) in [
        (path.clone(), StatusCode::NOT_FOUND, "not_found"),
        (
            format!("/v1/repo/{PROJECT}/missing/{ARCH}/_meta/{PACKAGE}"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            format!("{REMOTE_REPO_URL}/_meta/{PACKAGE}"),
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected",
        ),
        (
            format!("{path}?kind=failed"),
            StatusCode::BAD_REQUEST,
            "invalid_meta_kind",
        ),
    ] {
        assert_error(fixture.download(&url).await, status, code).await?;
    }

    let failed = fixture.schedule_with_meta(FAILED_JOB_META).await?;
    let token = capability(failed, 0, 0);
    let forbidden = send(
        &fixture.app,
        Method::GET,
        &path,
        token.as_str(),
        &[],
        Body::empty(),
    )
    .await;
    assert_error(forbidden, StatusCode::FORBIDDEN, "forbidden").await?;
    let files = fixture
        .stage(
            failed,
            &[("meta", WORKER_META.as_bytes()), ("logfile", b"failed\n")],
        )
        .await;
    submit(&fixture, failed, BuildOutcome::Failed, files).await?;
    assert_response(fixture.download(&path).await, FAILED_JOB_META).await;
    assert_error(
        fixture.download(&format!("{path}?kind=success")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    assert_eq!(
        fixture
            .download(&format!("/repos/main{path}"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    fixture.close().await;
    Ok(())
}
