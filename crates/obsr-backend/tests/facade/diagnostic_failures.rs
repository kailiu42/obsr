use std::time::Duration;

use anyhow::Result;
use obsr_backend::diagnostics::v1::{
    DiagnosticError, Diagnostics, ExitStage, FailureKind, FailureLogState, SourceState,
};
use obsr_db::build::ReaperEpoch;
use obsr_db::build::jobs::PgBuildJobQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::redis::{Redis, RedisOptions};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestRedis;
use obsr_model::types::Attempt;
use tokio::time::{sleep, timeout};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{ARCHIVE_PATH, Fixture, LIVE_LOG_TEST_LOCK};

#[tokio::test]
async fn an_expired_historical_attempt_never_reads_its_retry_or_the_package_log() -> Result<()> {
    let _guard = LIVE_LOG_TEST_LOCK.lock().await;
    let shard = MockServer::start().await;
    let (mut fixture, valkey) = tokio::join!(Fixture::start(&shard), TestRedis::start());
    let redis = valkey.redis();
    fixture.backend = fixture.backend.with_redis(redis.clone());
    fixture.enqueue_jobs(&[&fixture.package]).await;
    let first = fixture.claim_job("first-worker").await;
    let job = first.job.id.to_string();
    sqlx::query(
        "UPDATE build_jobs SET lease_expires_at = statement_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(first.job.id.get())
    .execute(fixture.db.db().pool())
    .await?;
    let leader = LeaderElector::new(fixture.db.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "failure-diagnostics-test")
        .await?
        .expect("become reaper");
    PgBuildJobQueue::new(fixture.db.db())
        .reap(
            &ReaperEpoch {
                epoch: leader.epoch(),
            },
            &[first],
        )
        .await?;
    let second = fixture.claim_job("second-worker").await;
    assert_eq!(second.job.id, first.job.id);
    assert_eq!(second.job.attempt, Attempt::new(2));
    redis
        .append_log(
            &job,
            second.job.attempt.get(),
            0,
            b"error: Bad exit status from /work (%build)\n",
        )
        .await?;
    redis
        .append_log(
            &job,
            first.job.attempt.get(),
            0,
            b"error: Bad exit status from /work (%check)\n",
        )
        .await?;
    let diagnostics = Diagnostics::new(&fixture.backend, None, "failure-test");
    assert_eq!(
        diagnostics.failures(first.job, 0, None).await,
        Err(DiagnosticError::NotFound),
        "a historical log cannot prove its own PostgreSQL attempt"
    );

    sqlx::query(
        "INSERT INTO build_job_history (
             project_name, repository_name, arch, package_name, job_id, attempt,
             srcmd5, versrel, bcnt, ready_at, finished_at, code, worker_id
         ) SELECT 'Former', 'archive', arch, package_name, id, 1, srcmd5, versrel,
                  bcnt, ready_at, statement_timestamp(), 'failed', 'first-worker'
           FROM build_jobs WHERE id = $1",
    )
    .bind(first.job.id.get())
    .execute(fixture.db.db().pool())
    .await?;
    let old = diagnostics.failures(first.job, 0, Some("%check")).await?;
    assert_eq!(old.data.log_source, Some("valkey"));
    assert_eq!(old.data.markers[0].stage, Some(ExitStage::Check));
    let retry = diagnostics.failures(second.job, 0, None).await?;
    assert_eq!(retry.data.markers[0].stage, Some(ExitStage::Build));

    let expiring = Redis::new(
        valkey.url(),
        RedisOptions {
            key_prefix: valkey.key_prefix().to_owned(),
            log_ttl: Duration::from_millis(1),
            ..RedisOptions::default()
        },
    )?;
    assert!(expiring.finish_log(&job, first.job.attempt.get()).await?);
    timeout(Duration::from_secs(2), async {
        while redis
            .log_end(&job, first.job.attempt.get())
            .await?
            .is_some()
        {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, redis::RedisError>(())
    })
    .await??;
    let old = diagnostics.failures(first.job, 0, None).await?;
    assert_eq!(old.data.state, FailureLogState::Expired);
    assert!(old.data.markers.is_empty());
    assert_eq!(old.data.log_end, None);
    assert!(old.partial);
    assert!(
        old.sources.iter().any(|source| {
            source.name == "repostore" && source.state == SourceState::Unavailable
        })
    );
    assert_eq!(
        diagnostics
            .failures(second.job, 0, None)
            .await?
            .data
            .markers[0]
            .stage,
        Some(ExitStage::Build)
    );
    assert!(
        shard
            .received_requests()
            .await
            .expect("request recording enabled")
            .is_empty(),
        "history must not use any shard or the Last package log"
    );
    drop(leader);
    valkey.close().await;
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn a_current_committed_attempt_validates_its_own_sealed_range_and_eof() -> Result<()> {
    let shard = MockServer::start().await;
    let (mut fixture, valkey) = tokio::join!(Fixture::start(&shard), TestRedis::start());
    fixture.backend = fixture.backend.with_redis(valkey.redis().clone());
    let job = fixture.commit_job().await;
    valkey
        .redis()
        .append_log(&job.id.to_string(), job.attempt.get(), 0, b"header\n")
        .await?;
    let current_placement = MockServer::start().await;
    let moved_url = current_placement.uri();
    let mut tx = fixture.db.db().pool().begin().await?;
    let moved = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "moved",
                internal_url: &moved_url,
                external_url: &moved_url,
                default: ShardDefault::Keep,
            },
        )
        .await?;
    // Move only the project route; the current job still references its original shard.
    sqlx::query("SET LOCAL obsr.allow_shard_move = 'on'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE projects SET repo_shard_id = $1 WHERE name = $2")
        .bind(moved.id)
        .bind(fixture.prpa.project().as_str())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let sealed_path = format!("/v1/jobs/{}/{}/_log", job.id.get(), job.attempt.get());
    let log = "header\nerror: Bad exit status from /private/tmp (%install)";
    let length = log.len() as u64;
    let range = format!("bytes 0-{}/{length}", length - 1);
    let _sealed = Mock::given(method("GET"))
        .and(path(sealed_path.as_str()))
        .and(header("range", "bytes=0-65535"))
        .respond_with(
            ResponseTemplate::new(206)
                .set_body_string(log)
                .insert_header("content-range", range.as_str()),
        )
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    let unsatisfied = format!("bytes */{length}");
    let after_end = format!("bytes={length}-{}", length + 65535);
    let _unsatisfiable = Mock::given(method("GET"))
        .and(path(sealed_path.as_str()))
        .and(header("range", after_end.as_str()))
        .respond_with(
            ResponseTemplate::new(416).insert_header("content-range", unsatisfied.as_str()),
        )
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    Mock::given(path(ARCHIVE_PATH))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&shard)
        .await;

    let diagnostics = Diagnostics::new(&fixture.backend, None, "failure-test");
    let page = diagnostics.failures(job, 0, None).await?;
    assert_eq!(page.data.state, FailureLogState::Eof);
    assert_eq!(page.data.log_source, Some("repostore"));
    assert_eq!(page.data.log_end, Some(length));
    assert_eq!(page.data.markers[0].kind, FailureKind::RpmScriptExit);
    assert_eq!(page.data.markers[0].stage, Some(ExitStage::Install));
    assert_eq!(page.data.markers[0].line_number, Some(2));
    assert_eq!(page.data.markers[0].offset, 7);
    assert!(!page.partial);
    assert_eq!(page.next_cursor, None);

    let eof = diagnostics.failures(job, length + 1, None).await?;
    assert_eq!(eof.data.state, FailureLogState::Eof);
    assert_eq!(eof.data.log_end, Some(length));
    assert!(eof.data.markers.is_empty());
    assert!(
        current_placement
            .received_requests()
            .await
            .expect("request recording enabled")
            .is_empty(),
        "storage requests must use the current job's assigned shard, not the current project route"
    );
    valkey.close().await;
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn an_empty_live_log_distinguishes_archive_failure_from_missing_bytes() -> Result<()> {
    let shard = MockServer::start().await;
    let (mut fixture, valkey) = tokio::join!(Fixture::start(&shard), TestRedis::start());
    fixture.backend = fixture.backend.with_redis(valkey.redis().clone());
    let job = fixture.commit_job().await;
    let sealed_path = format!("/v1/jobs/{}/{}/_log", job.id.get(), job.attempt.get());
    let diagnostics = Diagnostics::new(&fixture.backend, None, "failure-test");
    for (response, expected, source_state) in [
        (
            ResponseTemplate::new(500),
            FailureLogState::Unavailable,
            SourceState::Unavailable,
        ),
        (
            ResponseTemplate::new(206).set_body_string("not a valid range response"),
            FailureLogState::Unavailable,
            SourceState::Unavailable,
        ),
        (
            ResponseTemplate::new(404),
            FailureLogState::Expired,
            SourceState::Stale,
        ),
    ] {
        let _mock = Mock::given(method("GET"))
            .and(path(sealed_path.as_str()))
            .respond_with(response)
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let page = diagnostics.failures(job, 0, None).await?;
        assert_eq!(page.data.state, expected);
        assert!(page.partial);
        assert!(page.data.markers.is_empty());
        assert_eq!(page.next_cursor, None);
        assert!(
            page.sources
                .iter()
                .any(|source| { source.name == "repostore" && source.state == source_state })
        );
    }
    valkey.close().await;
    fixture.db.close().await;
    Ok(())
}
