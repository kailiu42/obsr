use anyhow::{Context, Result};
use obsr_backend::{PublishedDownload, PublishedRepos};
use obsr_db::publish::{
    PgPublishWithdrawals, PgPublishedRepos, PublishInputs, PublishState,
    PublishWithdrawalRepository, PublishedRepoRepository,
};
use obsr_db::tasks::PgTaskQueue;
use serde_json::json;

use super::*;

#[tokio::test]
async fn selected_withdrawals_follow_configured_arches_and_only_queue_for_serving_snapshots()
-> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let id = fixture.target.repository_id;
    let arch = fixture.prpa.arch();
    let other = "aarch64".parse()?;
    let packages = [PACKAGE.parse()?];
    let pool = fixture.db.db().pool();
    assert_eq!(
        backend
            .unpublish_selected(prp, Some(&other), &packages)
            .await
            .unwrap_err()
            .kind(),
        BackendErrorKind::NotFound
    );

    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, prp.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    meta.children.repositories[0]
        .architectures
        .push(other.clone());
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;

    backend.unpublish_selected(prp, None, &packages).await?;
    let mut conn = pool.acquire().await?;
    let rows = PgPublishWithdrawals.list(&mut conn, id, None).await?;
    assert_eq!(rows.len(), 2);
    for expected in [arch, &other] {
        assert!(
            rows.iter()
                .any(|r| &r.arch == expected && r.package_name.as_ref() == Some(&packages[0]))
        );
    }
    let mut tx = pool.begin().await?;
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    let generation = PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            id,
            generation,
            "serving",
            &PublishInputs::new(),
            false,
        )
        .await?;
    tx.commit().await?;
    backend.unpublish_selected(prp, Some(arch), &[]).await?;
    let rows = PgPublishWithdrawals.list(&mut conn, id, None).await?;
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .any(|r| &r.arch == arch && r.package_name.is_none())
    );
    backend.unpublish_selected(prp, None, &[]).await?;
    assert!(
        PgPublishWithdrawals
            .list(&mut conn, id, None)
            .await?
            .is_empty()
    );
    assert_eq!(
        PublishedRepos::status(backend, prp)
            .await?
            .context("withdrawn")?
            .state,
        PublishState::Unpublished
    );
    backend
        .unpublish_selected(prp, Some(&other), &packages)
        .await?;
    let rows = PgPublishWithdrawals.list(&mut conn, id, None).await?;
    assert!(
        matches!(&rows[..], [r] if r.arch == other && r.package_name.as_ref() == Some(&packages[0]))
    );
    drop(conn);
    let tasks = PgTaskQueue::new(fixture.db.db())
        .claim(
            &format!("publish:{}", project.repo_shard_id),
            4,
            Duration::from_secs(30),
            "test",
        )
        .await?;
    assert_eq!(tasks.len(), 2);
    assert!(tasks.iter().any(|t| t.item.kind == "reconcile"));
    assert!(tasks.iter().any(|t| t.item.kind == "publish"
        && t.item.payload == json!({"repository_id":id,"fence":generation})));
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn status_tracks_the_served_snapshot_and_unpublish_is_atomic_with_reconciliation()
-> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let id = fixture.target.repository_id;
    let pool = fixture.db.db().pool();
    let missing = "Factory/missing".parse()?;
    assert_eq!(
        PublishedRepos::status(backend, &missing)
            .await
            .unwrap_err()
            .kind(),
        BackendErrorKind::NotFound
    );
    assert!(PublishedRepos::status(backend, prp).await?.is_none());
    assert!(backend.list_repositories(prp.project()).await?.is_empty());

    let mut tx = pool.begin().await?;
    let shard_id = PgProjects
        .get_by_name(&mut tx, prp.project())
        .await?
        .context("fixture project")?
        .repo_shard_id;
    let inputs = PublishInputs::new();
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    PgPublishedRepos
        .switch_snapshot(&mut tx, id, generation, "empty", &inputs, true)
        .await?;
    tx.commit().await?;
    assert!(PublishedRepos::status(backend, prp).await?.is_none());
    assert_eq!(
        backend.list_repositories(prp.project()).await?,
        [prp.repository().clone()]
    );

    let mut tx = pool.begin().await?;
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    let published = PgPublishedRepos
        .switch_snapshot(&mut tx, id, generation, "previous", &inputs, false)
        .await?;
    tx.commit().await?;
    let row = PublishedRepos::status(backend, prp)
        .await?
        .context("nonempty publication")?;
    assert_eq!(row.state, PublishState::Published);
    assert_eq!(row.generation, published);
    assert!(row.published_at.is_some());

    let mut tx = pool.begin().await?;
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    PgPublishedRepos
        .mark_failed(&mut tx, id, generation, "failed")
        .await?;
    tx.commit().await?;
    let row = PublishedRepos::status(backend, prp)
        .await?
        .context("failed publication")?;
    assert_eq!(row.state, PublishState::Failed);
    assert_eq!(row.current_snapshot.as_deref(), Some("previous"));
    assert_eq!(
        backend.list_repositories(prp.project()).await?,
        [prp.repository().clone()]
    );

    sqlx::query("ALTER TABLE tasks ADD CONSTRAINT reject_reconcile CHECK (kind <> 'reconcile')")
        .execute(pool)
        .await?;
    assert_eq!(
        backend.unpublish(prp).await.unwrap_err().kind(),
        BackendErrorKind::Internal
    );
    assert_eq!(PublishedRepos::status(backend, prp).await?, Some(row));
    sqlx::query("ALTER TABLE tasks DROP CONSTRAINT reject_reconcile")
        .execute(pool)
        .await?;

    backend.unpublish(prp).await?;
    let withdrawn = PublishedRepos::status(backend, prp)
        .await?
        .context("withdrawn")?;
    assert_eq!(withdrawn.state, PublishState::Unpublished);
    assert_eq!(withdrawn.current_snapshot, None);
    assert!(backend.list_repositories(prp.project()).await?.is_empty());
    let queue = PgTaskQueue::new(fixture.db.db());
    let tasks = queue
        .claim(
            &format!("publish:{shard_id}"),
            2,
            Duration::from_secs(30),
            "test",
        )
        .await?;
    assert!(
        matches!(&tasks[..], [task] if task.item.kind == "reconcile" && task.item.payload == json!({"repository_id": id}))
    );
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn unpublish_clears_yocto_plan_pins_only_if_pointer_commit_succeeds() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let id = fixture.target.repository_id;
    let arch = fixture.prpa.arch();
    let db = fixture.db.db();
    let mut tx = db.pool().begin().await?;
    sqlx::query("INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)")
        .bind(id)
        .bind(arch.as_str())
        .execute(&mut *tx)
        .await?;
    let plan: i64 = sqlx::query_scalar(
        "WITH context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, $2, repeat('a', 64), '{}') RETURNING id
         ), task AS (
             INSERT INTO yocto_tasks
                 (kind, context_id, repository_id, arch, state, attempt,
                  max_attempts, generation, settled_at)
             SELECT 'plan', id, $1, $2, 'succeeded', 1, 1, 1, 0 FROM context
             RETURNING id, context_id
         )
         INSERT INTO yocto_plans
             (context_id, repository_id, arch, epoch, generation, settled_at, task_id, blob_sha256)
         SELECT context_id, $1, $2, 1, 1, 0, id, repeat('b', 64) FROM task RETURNING id",
    )
    .bind(id)
    .bind(arch.as_str())
    .fetch_one(&mut *tx)
    .await?;
    obsr_db::yocto::publications::retain(&mut tx, id, Some(("yocto", &[(arch.clone(), plan)])))
        .await?;
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            id,
            generation,
            "yocto",
            &[(arch.clone(), 1)].into(),
            false,
        )
        .await?;
    tx.commit().await?;
    let pins = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT plan_id FROM yocto_plan_publication_refs WHERE repository_id = $1",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
    };
    sqlx::query("ALTER TABLE tasks ADD CONSTRAINT reject_reconcile CHECK (kind <> 'reconcile')")
        .execute(db.pool())
        .await?;
    assert_eq!(
        backend.unpublish(prp).await.unwrap_err().kind(),
        BackendErrorKind::Internal
    );
    assert_eq!(pins().await?, [plan]);
    assert_eq!(
        PublishedRepos::status(backend, prp)
            .await?
            .context("published")?
            .current_snapshot
            .as_deref(),
        Some("yocto")
    );
    sqlx::query("ALTER TABLE tasks DROP CONSTRAINT reject_reconcile")
        .execute(db.pool())
        .await?;
    backend.unpublish(prp).await?;
    assert!(pins().await?.is_empty());
    assert_eq!(
        PublishedRepos::status(backend, prp)
            .await?
            .context("withdrawn")?
            .state,
        PublishState::Unpublished
    );
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn withdrawing_before_the_first_round_leaves_a_fence_and_repeated_requests_reconcile()
-> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let shard_id = PgProjects
        .get_by_name(&mut *fixture.db.db().pool().acquire().await?, prp.project())
        .await?
        .context("fixture project")?
        .repo_shard_id;
    backend.unpublish(prp).await?;
    let first = PublishedRepos::status(backend, prp)
        .await?
        .context("fence")?;
    assert_eq!(first.state, PublishState::Unpublished);
    // A scheduler transaction produces a request between two withdrawals,
    // but its event is not delivered until after the second one commits.
    use obsr_model::events::{EventPayload, RepoFinishedV2};
    let mut producer = fixture.db.db().pool().begin().await?;
    let id = fixture.target.repository_id;
    obsr_db::advisory::xact_lock(&mut producer, "publish-request", &id.to_string()).await?;
    let event = RepoFinishedV2::new(
        fixture.prpa.clone(),
        id.try_into()?,
        Some(first.generation.try_into()?),
    );
    obsr_db::events::append(
        &mut producer,
        &obsr_db::events::NewEvent {
            kind: RepoFinishedV2::TYPE,
            version: RepoFinishedV2::VERSION.try_into()?,
            payload: &json!(event),
        },
    )
    .await?;
    let release = async move {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
        )
        .fetch_one(&mut *producer)
        .await?
        {
            tokio::task::yield_now().await;
        }
        producer.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            async { Ok::<_, anyhow::Error>(backend.unpublish(prp).await?) },
            release
        )
    })
    .await
    .context("second withdrawal must wait for the producer")??;
    let second = PublishedRepos::status(backend, prp)
        .await?
        .context("second withdrawal")?;
    assert_eq!(second.state, PublishState::Unpublished);
    assert!(
        second.generation
            > event
                .publication_generation
                .context("production fence")?
                .get()
    );
    assert!(second.current_snapshot.is_none());
    let tasks = PgTaskQueue::new(fixture.db.db())
        .claim(
            &format!("publish:{shard_id}"),
            3,
            Duration::from_secs(30),
            "test",
        )
        .await?;
    assert_eq!(tasks.len(), 2);
    assert!(tasks.iter().all(|task| task.item.kind == "reconcile"));
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn reads_yocto_feed_metadata_and_conditional_byte_ranges_through_the_project_shard()
-> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let names = [
        "x86_64".parse()?,
        "feed".parse()?,
        "core2-64".parse()?,
        "repodata".parse()?,
        "repomd.xml".parse()?,
    ];
    let root = "/v1/published/Factory/standard/x86_64/feed/core2-64/repodata";
    Mock::given(method("GET"))
        .and(path(root))
        .and(header("authorization", "Bearer facade-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name":"repomd.xml", "size":6, "directory":false}
        ])))
        .mount(&shard)
        .await;
    let entries = backend.list(prp, &names[..4]).await?;
    assert!(
        matches!(&entries[..], [entry] if entry.name == "repomd.xml" && !entry.directory && entry.size == 6)
    );
    let file = format!("{root}/repomd.xml");
    Mock::given(method("GET"))
        .and(path(file.as_str()))
        .and(header("authorization", "Bearer facade-test-token"))
        .and(header("range", "bytes=1-3"))
        .and(header("if-none-match", "\"old\""))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("etag", "\"new\"")
                .insert_header("content-range", "bytes 1-3/6")
                .set_body_string("xml"),
        )
        .mount(&shard)
        .await;
    let response = backend
        .open(
            prp,
            &names,
            Some(ByteRange::Inclusive { start: 1, end: 3 }),
            Some("\"old\""),
        )
        .await?;
    let PublishedDownload::File(download) = response else {
        anyhow::bail!("a different ETag must return a body")
    };
    assert_eq!(download.content_range.context("range")?.complete_length, 6);
    assert_eq!(download.etag.as_deref(), Some("\"new\""));
    assert_eq!(body(download).await, b"xml");
    Mock::given(method("GET"))
        .and(path(file))
        .and(header("authorization", "Bearer facade-test-token"))
        .and(header("if-none-match", "\"new\""))
        .respond_with(ResponseTemplate::new(304).insert_header("etag", "\"new\""))
        .mount(&shard)
        .await;
    assert!(matches!(
        backend.open(prp, &names, None, Some("\"new\"")).await?,
        PublishedDownload::NotModified { etag } if etag == "\"new\""
    ));
    fixture.db.close().await;
    Ok(())
}
