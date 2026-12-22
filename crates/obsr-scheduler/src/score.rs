//! Critical-path and decayed-utilization updates to the dispatch queue.
use crate::{
    conflict::{CheckConflict, ConflictCause},
    core::score::{dispatch_score_with_bucket, tail_bucket, with_tail},
};
use anyhow::Result;
use obsr_db::build::{
    SchedulerEpoch, Target,
    jobs::{BuildJobRepository, BuildJobState, JobAttempt, PgBuildJobs},
    scheduling::{
        list_scheduled_for_scoring, list_scheduling_targets, list_target_jobs, recent_builds,
    },
};
use obsr_model::types::Prp;
use sqlx::{PgPool, PgTransaction};
use std::collections::{BTreeMap, HashMap, HashSet};
use time::Duration;

async fn scheduled_attempts(
    tx: &mut PgTransaction<'_>,
    target: &Target,
) -> Result<HashSet<JobAttempt>> {
    Ok(list_target_jobs(tx, target)
        .await?
        .into_iter()
        .filter(|job| job.state == BuildJobState::Scheduled)
        .map(|job| job.job)
        .collect())
}

/// Updates tails and their score buckets in the check's transaction.
///
/// The caller must roll back the transaction on error.
pub(crate) async fn apply_tails(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    tails: &[(JobAttempt, Option<u64>)],
) -> Result<()> {
    let updated = PgBuildJobs.refresh_tail_seconds(tx, epoch, tails).await?;
    if updated == 0 {
        return Ok(());
    }

    let mut requested: HashMap<_, _> = tails
        .iter()
        .map(|&(job, tail)| (job.id, (job, tail)))
        .collect();
    let partial = updated != tails.len() as u64;
    if partial {
        // Unchanged, stale and locked attempts all contribute to the short count.
        let scheduled = scheduled_attempts(tx, target).await?;
        requested.retain(|_, (job, _)| scheduled.contains(job));
    }

    let scores: Vec<_> = list_scheduled_for_scoring(tx, &target.arch)
        .await?
        .into_iter()
        .filter(|job| job.repository_id == target.repository_id)
        .filter_map(|job| {
            let (_, tail) = requested.get(&job.id)?;
            let score = with_tail(job.dispatch_score, tail.unwrap_or_default());
            (job.dispatch_score != score).then_some((job.id, score))
        })
        .collect();
    if scores.is_empty() {
        return Ok(());
    }

    let scored = PgBuildJobs
        .refresh_dispatch_scores(tx, epoch, &scores)
        .await?;
    if scored != scores.len() as u64 {
        return Err(CheckConflict::new(ConflictCause::Jobs).into());
    }
    if partial {
        // A dispatcher can release a skipped row between the two updates. Score
        // writes now hold each row lock, so check its attempt and reapply its tail.
        let scheduled = scheduled_attempts(tx, target).await?;
        let retry: Vec<_> = scores.iter().map(|(id, _)| requested[id]).collect();
        if !retry.iter().all(|(job, _)| scheduled.contains(job)) {
            return Err(CheckConflict::new(ConflictCause::Jobs).into());
        }
        PgBuildJobs.refresh_tail_seconds(tx, epoch, &retry).await?;
    }
    Ok(())
}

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
            let score = dispatch_score_with_bucket(
                0,
                (used * 256.0).round() as u16,
                job.reason.as_deref() == Some("source change"),
                tail_bucket(job.dispatch_score),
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
    use crate::core::score::dispatch_score;
    use crate::runtime::fixtures::Fixture;
    use obsr_db::testing::TestDb;
    use obsr_model::types::{Attempt, JobId};
    use sqlx::PgConnection;

    async fn scoring_row(conn: &mut PgConnection, id: JobId) -> Result<(Option<i64>, f64, String)> {
        Ok(sqlx::query_as(
            "SELECT tail_seconds, dispatch_score, xmin::text FROM build_jobs WHERE id = $1",
        )
        .bind(id.get())
        .fetch_one(conn)
        .await?)
    }

    #[tokio::test]
    async fn applying_tails_updates_only_matching_changed_attempts() -> Result<()> {
        let test = TestDb::start().await;
        let pool = test.db().pool();
        let fixture = Fixture::new(test.db()).await;
        let mut tx = pool.begin().await?;
        let provider = fixture.job(&mut tx, "provider").await;
        let unaffected = fixture.job(&mut tx, "unaffected").await;
        let stale = fixture.job(&mut tx, "stale").await;
        let locked = fixture.job(&mut tx, "locked").await;
        let initial_score = dispatch_score(-2, 19, true, 0, 61);
        PgBuildJobs
            .refresh_dispatch_scores(&mut tx, &fixture.epoch, &[(provider, initial_score)])
            .await?;
        tx.commit().await?;

        let mut lock = pool.begin().await?;
        sqlx::query("SELECT id FROM build_jobs WHERE id = $1 FOR UPDATE")
            .bind(locked.get())
            .fetch_one(&mut *lock)
            .await?;
        let mut tx = pool.begin().await?;
        let unaffected_before = scoring_row(&mut tx, unaffected).await?;
        let stale_before = scoring_row(&mut tx, stale).await?;
        let locked_before = scoring_row(&mut tx, locked).await?;
        let current = |id| JobAttempt {
            id,
            attempt: Attempt::new(0),
        };
        let tails = [
            (current(provider), Some(2400)),
            (
                JobAttempt {
                    id: stale,
                    attempt: Attempt::new(1),
                },
                Some(4800),
            ),
            (current(locked), Some(9600)),
        ];
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            apply_tails(&mut tx, &fixture.epoch, &fixture.target, &tails),
        )
        .await?
        .expect_err("a skipped score must prevent committing a partial update");
        assert_eq!(
            crate::conflict::conflict_cause(&error),
            Some(ConflictCause::Jobs)
        );
        tx.rollback().await?;
        lock.rollback().await?;

        let mut tx = pool.begin().await?;
        let (seconds, score, _) = scoring_row(&mut tx, provider).await?;
        assert_eq!((seconds, score), (None, initial_score));
        apply_tails(&mut tx, &fixture.epoch, &fixture.target, &tails[..2]).await?;
        let (seconds, score, _) = scoring_row(&mut tx, provider).await?;
        assert_eq!(seconds, Some(2400));
        assert_eq!(score, dispatch_score(-2, 19, true, 2400, 61));
        assert_eq!(scoring_row(&mut tx, unaffected).await?, unaffected_before);
        assert_eq!(scoring_row(&mut tx, stale).await?, stale_before);
        assert_eq!(scoring_row(&mut tx, locked).await?, locked_before);
        tx.commit().await?;

        let mut tx = pool.begin().await?;
        apply_tails(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &[(current(provider), Some(1200))],
        )
        .await?;
        let narrowed = scoring_row(&mut tx, provider).await?;
        assert_eq!(
            (narrowed.0, narrowed.1),
            (Some(1200), dispatch_score(-2, 19, true, 1200, 61))
        );
        tx.commit().await?;

        let mut tx = pool.begin().await?;
        apply_tails(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &[(current(provider), Some(1200))],
        )
        .await?;
        assert_eq!(scoring_row(&mut tx, provider).await?, narrowed);
        tx.commit().await?;

        let mut tx = pool.begin().await?;
        apply_tails(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &[(current(provider), None)],
        )
        .await?;
        let (seconds, score, _) = scoring_row(&mut tx, provider).await?;
        assert_eq!((seconds, score), (None, initial_score));
        tx.commit().await?;

        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn refreshing_preserves_tail_bucket_and_rewards_waiting() -> Result<()> {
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
        apply_tails(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            &[(
                JobAttempt {
                    id: provider,
                    attempt: Attempt::new(0),
                },
                Some(1200),
            )],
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
        assert_eq!(tail_bucket(jobs[0].dispatch_score), 162);
        assert!(jobs[1].dispatch_score > jobs[2].dispatch_score);
        drop(conn);
        drop(fixture);
        test.close().await;
        Ok(())
    }
}
