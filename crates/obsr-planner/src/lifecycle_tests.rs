use std::num::NonZeroU16;

use obsr_db::{
    build::{SchedulerEpoch, Target},
    testing::TestDb,
    yocto::{plans, projects},
};
use obsr_model::yocto::YoctoRole;

use super::*;

async fn enqueue(pool: &PgPool) -> Result<i64> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'src', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await?;
    let project: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Composition', s.id, r.id FROM storage_shards s, storage_shards r
         WHERE s.kind = 'src' AND r.kind = 'repo' RETURNING projects.id",
    )
    .fetch_one(&mut *tx)
    .await?;
    projects::install_role(&mut tx, project, YoctoRole::Composition).await?;
    let repository_id = sqlx::query_scalar(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'machine') RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, 'x86_64', 0)",
    ).bind(repository_id).execute(&mut *tx).await?;
    let target = Target {
        repository_id,
        arch: "x86_64".parse()?,
    };
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'fixture', clock_timestamp())",
    ).bind(SchedulerEpoch::election_name(&target.arch)).execute(&mut *tx).await?;
    let context = tasks::store_context(
        &mut tx,
        &target,
        &"ab".repeat(32).parse()?,
        &json!({"fixture": true}),
    )
    .await?;
    let generation = plans::request(&mut tx, &target).await?;
    let task = plans::start_plan(
        &mut tx,
        &epoch,
        &target,
        generation,
        context,
        NonZeroU16::MIN.saturating_add(1),
    )
    .await?
    .context("expected new plan task")?;
    tx.commit().await?;
    Ok(task)
}

async fn claim(pool: &PgPool) -> Result<LeasedTask> {
    let mut tx = pool.begin().await?;
    let claim = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await?
        .into_iter()
        .next()
        .context("expected a pending plan")?;
    tx.commit().await?;
    Ok(claim)
}

#[tokio::test]
async fn recovery_and_completion_use_the_exact_live_database_lease() -> Result<()> {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = enqueue(pool).await?;
    let first = claim(pool).await?;
    assert_eq!(first.lease.task_id, id);
    assert_eq!(live(pool, first.lease).await?.as_ref(), Some(&first));

    let mut tx = pool.begin().await?;
    let extended = tasks::renew(&mut tx, first.lease, Duration::from_secs(90)).await?;
    tx.commit().await?;
    assert!(extended > first.lease_expires_at);

    // Simulate the clock passing the end of the first claim without a sleep.
    sqlx::query("UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    assert!(live(pool, first.lease).await?.is_none());
    let mut tx = pool.begin().await?;
    assert_eq!(tasks::reap_expired(&mut tx, 1).await?, 1);
    tx.commit().await?;
    let second = claim(pool).await?;
    assert_eq!(second.lease.task_id, id);
    assert_ne!(second.lease.lease_id, first.lease.lease_id);

    let digest = "cd".repeat(32).parse()?;
    let stats =
        json!({"context_id": second.context_id, "target_overrides": {"virtual/kernel": "kernel"}});
    let result = Completion::Planned {
        blob_sha256: &digest,
        stats: &stats,
    };
    let stale = commit(pool, first.lease, result)
        .await
        .expect_err("stale attempt must be rejected");
    assert!(matches!(
        stale.downcast_ref::<TaskError>(),
        Some(TaskError::LeaseLost)
    ));
    assert!(
        tasks::output(&mut *pool.acquire().await?, id)
            .await?
            .is_none()
    );
    commit(pool, second.lease, result).await?;
    assert!(live(pool, second.lease).await?.is_none());
    assert_eq!(
        tasks::output(&mut *pool.acquire().await?, id).await?,
        Some(json!({"blob_sha256": digest, "stats": stats}))
    );

    let mut tx = pool.begin().await?;
    let generation = plans::request(&mut tx, &second.target).await?;
    let epoch = SchedulerEpoch {
        arch: second.target.arch.clone(),
        epoch: 1,
    };
    let cancelled_id = plans::start_plan(
        &mut tx,
        &epoch,
        &second.target,
        generation,
        second.context_id,
        NonZeroU16::MIN,
    )
    .await?
    .context("expected a fresh planning generation")?;
    tx.commit().await?;
    let cancelled = claim(pool).await?;
    assert_eq!(cancelled.lease.task_id, cancelled_id);
    sqlx::query("UPDATE yocto_tasks SET state = 'cancelled', lease_id = NULL, lease_expires_at = NULL WHERE id = $1")
        .bind(cancelled_id).execute(pool).await?;
    assert!(live(pool, cancelled.lease).await?.is_none());
    assert!(matches!(
        commit(pool, cancelled.lease, result)
            .await
            .expect_err("cancelled attempt cannot complete")
            .downcast_ref::<TaskError>(),
        Some(TaskError::LeaseLost)
    ));
    assert!(
        tasks::output(&mut *pool.acquire().await?, cancelled_id)
            .await?
            .is_none()
    );
    fixture.close().await;
    Ok(())
}
