//! Decayed utilization, following bs_dispatch's integral over each build interval.
use crate::core::score::{dispatch_score, needed};
use anyhow::Result;
use obsr_db::build::{
    SchedulerEpoch,
    jobs::{BuildJobRepository, BuildJobState, PgBuildJobs},
    scheduling::{list_scheduled_for_scoring, list_scheduling_targets, recent_builds},
};
use obsr_model::types::Prp;
use sqlx::PgPool;
use std::collections::BTreeMap;
use time::Duration;

fn decay(age: Duration) -> f64 {
    (-age.as_seconds_f64().max(0.0) / 14400.0).exp2()
}

pub async fn refresh(pool: &PgPool, epoch: &SchedulerEpoch) -> Result<()> {
    let mut conn = pool.acquire().await?;
    let jobs = list_scheduled_for_scoring(&mut conn, &epoch.arch).await?;
    if jobs.is_empty() {
        return Ok(());
    }
    let now = crate::clock(&mut conn).await?;
    let mut load = BTreeMap::<Prp, f64>::new();
    for build in recent_builds(&mut conn, &epoch.arch, now - Duration::days(4)).await? {
        if let Some(start) = build.started_at {
            *load.entry(build.prp).or_default() +=
                (1.0 - decay(build.finished_at - start)) * decay(now - build.finished_at);
        }
    }
    for job in PgBuildJobs.active_jobs(&mut conn).await? {
        if job.prpa.arch() == &epoch.arch && job.state == BuildJobState::Building {
            *load.entry(job.prpa.prp().clone()).or_default() += 1.0;
        }
    }
    let mut projects = BTreeMap::<i64, (f64, u32)>::new();
    let mut repos = BTreeMap::new();
    for repo in list_scheduling_targets(&mut conn, &epoch.arch).await? {
        let used = load
            .get(&Prp::new(repo.project, repo.repository))
            .copied()
            .unwrap_or_default();
        let (sum, count) = projects.entry(repo.project_id).or_default();
        *sum += used;
        *count += 1;
        repos.insert(repo.target.repository_id, used);
    }
    drop(conn);
    let scores: Vec<_> = jobs
        .into_iter()
        .filter_map(|job| {
            let &(total, count) = projects.get(&job.project_id)?;
            let used = (repos.get(&job.repository_id)? + total / f64::from(count)) * 0.5;
            let wait = (now - job.ready_at).whole_seconds().max(0) as u64;
            let score = dispatch_score(
                0,
                (used * 256.0).round() as u16,
                job.reason.as_deref() == Some("source change"),
                needed(job.dispatch_score),
                wait,
            );
            (score != job.dispatch_score).then_some((job.id, score))
        })
        .collect();
    if !scores.is_empty() {
        let mut tx = pool.begin().await?;
        PgBuildJobs
            .refresh_dispatch_scores(&mut tx, epoch, &scores)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::fixtures::Fixture;
    use obsr_db::testing::TestDb;

    #[tokio::test]
    async fn refreshing_preserves_reverse_dependencies_and_rewards_waiting() -> Result<()> {
        let test = TestDb::start().await;
        let pool = test.db().pool();
        let fixture = Fixture::new(test.db()).await;
        let mut tx = pool.begin().await?;
        let new = fixture.job(&mut tx, "new").await;
        let old = fixture.job(&mut tx, "old").await;
        let provider = fixture.job(&mut tx, "provider").await;
        sqlx::query("UPDATE build_jobs SET ready_at=now()-interval '1 hour' WHERE id=$1")
            .bind(old.get())
            .execute(&mut *tx)
            .await?;
        PgBuildJobs
            .refresh_dispatch_scores(
                &mut tx,
                &fixture.epoch,
                &[(provider, dispatch_score(0, 0, false, 2, 0))],
            )
            .await?;
        tx.commit().await?;
        refresh(pool, &fixture.epoch).await?;
        let mut conn = pool.acquire().await?;
        let jobs = list_scheduled_for_scoring(&mut conn, &fixture.epoch.arch).await?;
        assert_eq!(
            jobs.iter().map(|j| j.id).collect::<Vec<_>>(),
            [provider, old, new]
        );
        assert_eq!(needed(jobs[0].dispatch_score), 2);
        assert!(jobs[1].dispatch_score > jobs[2].dispatch_score);
        drop(conn);
        drop(fixture);
        test.close().await;
        Ok(())
    }
}
