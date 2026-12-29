#[expect(dead_code, reason = "the scenario tests use different fixture helpers")]
mod common;

use std::collections::BTreeSet;
use std::pin::pin;
use std::time::Duration;

use anyhow::{Context, Result};
use common::{ARCH, Fixture, HDR, binary};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::{
    build::{
        ReaperEpoch,
        binaries::{BinaryRepository, PgBinaries},
        diagnostics::{DecisionInput, SchedulerReason, read_decision},
        jobs::{
            BuildJobRepository, BuildJobSelector, JobLease, MatchCursor, PgBuildJobQueue,
            PgBuildJobs,
        },
        meta::{BuildMetaRepository, PgBuildMeta},
        prpa_state::{PgPrpaState, PrpaStateRepository, PrpaStateUpdate},
    },
    leader::LeaderElector,
    source::prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository},
    testing::expire_build_job_lease,
};
use obsr_model::{
    types::{Arch, BuildOutcome, JobId, MultibuildName, PackageCode, RepoStateCode},
    xml::{self, BuildInfo},
};
use obsr_scheduler::conflict::{CheckConflict, ConflictCause};
use obsr_solv::{DistType, Pool};
use sqlx::PgPool;
use tokio::time::{sleep, timeout};

const CHANGED_HDR: &str = "fedcba9876543210fedcba9876543210";
const CONSUMER: &str = "consumer";
const BUSY: &str = "Busy";
const PROVIDERS: [&str; 5] = [
    "provider-a",
    "provider-b",
    "provider-c",
    "provider-d",
    "provider-e",
];
const WORK: &str = "work";
const STARTER: &str = "Starter";
const APP: &str = "app";
const RACE_WORKER: &str = "refresh-race-worker";
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn local_import_during_check_defers_completion_until_a_clean_check() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let project = "Starter";
    assert_eq!(f.check(project).await?.created, 1);
    f.race_import(
        project,
        f.claim(project, "app").await?,
        binary("app", "app", CHANGED_HDR),
    );
    let imported = f.check(project).await?;
    assert_eq!(imported.stale, BTreeSet::from([ConflictCause::Generation]));
    assert!(imported.state.dirty);
    assert!(
        imported
            .state
            .lastcheck
            .context("dirty checkpoint")?
            .get("diagnostics_v1")
            .is_none()
    );
    assert!(f.events("repo.finished").await?.is_empty());

    // Exercise suppression when the check would otherwise publish completion.
    f.race_solv(project);
    let ready = f.check(project).await?;
    assert_eq!(ready.state.state, RepoStateCode::Finished);
    assert_eq!(ready.stale, BTreeSet::from([ConflictCause::Generation]));
    assert!(
        ready.state.lastcheck.context("degraded checkpoint")?["published_generation"].is_null()
    );
    assert!(f.events("repo.finished").await?.is_empty());

    let clean = f.check(project).await?;
    assert!(clean.stale.is_empty());
    f.assert_expected(project, "imported").await?;
    let generation = {
        let mut conn = f.pool().acquire().await?;
        PgBinaries
            .full_generation(&mut conn, &f.target(project).target)
            .await?
    };
    assert_eq!(
        clean.state.lastcheck.context("clean checkpoint")?["published_generation"],
        generation,
    );
    f.check(project).await?;
    assert_eq!(
        f.events("repo.finished").await?,
        [f.finished_event(project, None)]
    );
    f.close().await;
    Ok(())
}

fn diagnostic_input(state: &PrpaStateUpdate, package: &str) -> Result<DecisionInput> {
    let input = &state.lastcheck.as_ref().context("checkpoint")?["diagnostics_v1"][package];
    Ok(DecisionInput {
        rev: serde_json::from_value(input["rev"].clone())?,
        version: serde_json::from_value(input["version"].clone())?,
    })
}

#[tokio::test]
async fn a_superseded_snapshot_rolls_back_enqueued_jobs_and_is_retried() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let project = "Starter";
    let target = f.target(project).target.clone();
    let mut winner = f.check(project).await?.state;
    let input = diagnostic_input(&winner, "app")?;
    f.change_source(project, "app").await?;
    winner.details = Some("another writer won".to_owned());
    f.race_snapshot(project, winner.clone());

    let error = f
        .check(project)
        .await
        .err()
        .context("snapshot must conflict")?;
    assert_eq!(
        error
            .downcast_ref::<CheckConflict>()
            .map(|error| error.cause),
        Some(ConflictCause::Snapshot),
    );
    assert_eq!(
        f.job_count(project).await?,
        1,
        "rolled back the replacement job"
    );
    let mut conn = f.pool().acquire().await?;
    assert_eq!(
        PgPrpaState
            .load(&mut conn, &target)
            .await?
            .context("winner")?
            .content,
        winner,
    );
    let package = "app".parse()?;
    assert!(
        read_decision(&mut conn, &target, &package, &input)
            .await?
            .is_none()
    );

    let checked = f.check(project).await?;
    assert_eq!(checked.created, 1);
    let next = diagnostic_input(&checked.state, "app")?;
    assert_ne!(next.version, input.version, "source inputs changed");
    let lease = f.claim(project, "app").await?;
    let checked = f.check(project).await?;
    assert_eq!(
        diagnostic_input(&checked.state, "app")?,
        next,
        "dispatch is not a solve input"
    );
    let evidence = read_decision(&mut conn, &target, &package, &next)
        .await?
        .context("clean evidence")?;
    assert_eq!(evidence.job, Some(lease.job));
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn claim_wins_scheduled_refresh_and_requeued_job_is_refreshed() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let checkpoint = f.check(STARTER).await?.state;
    let old = scheduled_app_id(&f).await?;
    change_preinstall(&f).await?;

    let pool = f.pool().clone();
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches,
                              sandbox, host_labels, worker_version, protocol_revision, slots)
         VALUES ($1, $1, 'test', $2, ARRAY[$2], 'test', '{}', 'test', 1, 1)",
    )
    .bind(RACE_WORKER)
    .bind(ARCH)
    .execute(&pool)
    .await?;
    let mut worker = pool.begin().await?;
    let worker_pid =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM workers WHERE worker_id = $1 FOR UPDATE")
            .bind(RACE_WORKER)
            .fetch_one(&mut *worker)
            .await?;

    let queue = PgBuildJobQueue::new(f.db.db());
    let arch = f.epoch.arch.clone();
    let (lease, error) = {
        let mut claim = pin!(claim_job(&queue, &arch, old));
        // The dispatcher locks the candidate before locking the worker's
        // generation. Its new dispatch state is not yet visible to the checker.
        let claim_pid = tokio::select! {
            result = &mut claim => anyhow::bail!("claim did not wait on the worker: {result:?}"),
            pid = timeout(LOCK_TIMEOUT, blocked_backend(&pool, worker_pid)) => pid??,
        };
        let mut refresh = pin!(f.check(STARTER));
        tokio::select! {
            result = &mut refresh => anyhow::bail!("refresh did not wait on the job: {:?}", result.err()),
            pid = timeout(LOCK_TIMEOUT, blocked_backend(&pool, claim_pid)) => { pid??; }
        }

        // Both scans saw Scheduled. Once the claim commits, the checker's
        // waiting cancellation can only request a live cancellation, not retire it.
        worker.commit().await?;
        let (claim, refresh) =
            timeout(LOCK_TIMEOUT, async { tokio::join!(claim, refresh) }).await?;
        (
            claim?.context("dispatcher must win the old job")?,
            refresh.err().context("refresh must retry after a claim")?,
        )
    };
    assert_eq!(lease.job.id, old);
    assert_eq!(
        error
            .downcast_ref::<CheckConflict>()
            .map(|error| error.cause),
        Some(ConflictCause::Jobs),
    );
    assert_eq!(
        cancellation(&pool, old).await?,
        ("dispatched".into(), None, false)
    );
    assert_eq!(f.job_count(STARTER).await?, 1);
    let mut conn = pool.acquire().await?;
    assert_eq!(
        PgPrpaState
            .load(&mut conn, &f.target(STARTER).target)
            .await?
            .context("checkpoint before recheck")?
            .content,
        checkpoint,
    );
    drop(conn);

    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(
        cancellation(&pool, old).await?,
        ("building".into(), None, false)
    );

    assert!(expire_build_job_lease(&pool, old).await?);
    let reaper = LeaderElector::new(f.db.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "refresh-race")
        .await?
        .context("test reaper leadership")?;
    let recovered = queue
        .reap(
            &ReaperEpoch {
                epoch: reaper.epoch(),
            },
            &[lease],
        )
        .await?;
    assert_eq!(recovered.len(), 1);
    drop(reaper);
    assert_eq!(scheduled_app_id(&f).await?, old);

    assert_eq!(f.check(STARTER).await?.created, 1);
    let replacement = scheduled_app_id(&f).await?;
    assert_ne!(replacement, old);
    assert_eq!(f.job_count(STARTER).await?, 2);
    assert!(claim_job(&queue, &arch, old).await?.is_none());
    assert_eq!(f.claim(STARTER, APP).await?.job.id, replacement);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduled_refresh_wins_before_dispatch_can_claim_old_job() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    let old = scheduled_app_id(&f).await?;
    change_preinstall(&f).await?;

    let pool = f.pool().clone();
    let mut checkpoint = pool.begin().await?;
    let checkpoint_pid = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM prpa_state WHERE repository_id = $1 AND arch = $2 FOR UPDATE",
    )
    .bind(f.target(STARTER).target.repository_id)
    .bind(ARCH)
    .fetch_one(&mut *checkpoint)
    .await?;
    let queue = PgBuildJobQueue::new(f.db.db());
    let arch = f.epoch.arch.clone();
    {
        let mut refresh = pin!(f.check(STARTER));
        // The check reaches snapshot commit after taking the old job's row lock.
        tokio::select! {
            result = &mut refresh => anyhow::bail!("refresh did not wait on the checkpoint: {:?}", result.err()),
            pid = timeout(LOCK_TIMEOUT, blocked_backend(&pool, checkpoint_pid)) => { pid??; }
        }
        assert!(
            timeout(LOCK_TIMEOUT, claim_job(&queue, &arch, old))
                .await??
                .is_none()
        );
        checkpoint.commit().await?;
        assert_eq!(timeout(LOCK_TIMEOUT, refresh).await??.created, 1);
    }

    assert_eq!(
        cancellation(&pool, old).await?,
        ("cancelled".into(), Some("discard".into()), true),
    );
    assert!(claim_job(&queue, &arch, old).await?.is_none());
    let replacement = scheduled_app_id(&f).await?;
    assert_ne!(replacement, old);
    assert_eq!(f.job_count(STARTER).await?, 2);
    assert_eq!(f.claim(STARTER, APP).await?.job.id, replacement);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn refreshing_queued_successor_preserves_same_source_signing_predecessor() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let mut checkpoint = f.check(STARTER).await?.state;
    let predecessor = scheduled_app_id(&f).await?;
    sqlx::query("UPDATE build_jobs SET sign = true WHERE id = $1")
        .bind(predecessor.get())
        .execute(f.pool())
        .await?;
    let lease = f.claim(STARTER, APP).await?;
    assert_eq!(lease.job.id, predecessor);

    let mut tx = f.pool().begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, &[])
        .await?;
    // The runnable uniqueness constraint lets a successor coexist with this
    // signing job. Seed it with the very same inputs to isolate refresh policy.
    let old = JobId::new(
        sqlx::query_scalar(
            "INSERT INTO build_jobs
                (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, verifymd5,
                 rev, versrel, bcnt, reason, buildinfo, sign, epoch, meta, meta_md5, recipe_type)
             SELECT repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, verifymd5,
                 rev, versrel, bcnt, reason, buildinfo, sign, epoch, meta, meta_md5, recipe_type
             FROM build_jobs WHERE id = $1 RETURNING id",
        )
        .bind(predecessor.get())
        .fetch_one(&mut *tx)
        .await?,
    );
    checkpoint.lastcheck.as_mut().context("queued checkpoint")?["queued_inputs"][APP]["job_id"] =
        serde_json::to_value(old)?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &f.target(STARTER).target, &checkpoint)
        .await?;
    tx.commit().await?;

    change_preinstall(&f).await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    assert_eq!(
        cancellation(f.pool(), predecessor).await?,
        ("signing".into(), None, false),
    );
    let task_state: String = sqlx::query_scalar("SELECT state FROM sign_tasks WHERE job_id = $1")
        .bind(predecessor.get())
        .fetch_one(f.pool())
        .await?;
    assert_eq!(task_state, "pending");
    assert_eq!(
        cancellation(f.pool(), old).await?,
        ("cancelled".into(), Some("discard".into()), true),
    );
    let replacement = scheduled_app_id(&f).await?;
    assert_ne!(replacement, old);
    assert_eq!(f.job_count(STARTER).await?, 3);
    assert_eq!(f.claim(STARTER, APP).await?.job.id, replacement);
    f.close().await;
    Ok(())
}

async fn change_preinstall(f: &Fixture) -> Result<()> {
    let mut tx = f.pool().begin().await?;
    PgProjectConfigs
        .commit(
            &mut tx,
            f.target(STARTER).project_id,
            NewProjectConfig {
                content: "Preinstall: bootstrap vm\nVMinstall: bootstrap vm\nRunscripts: bootstrap",
                user_login: &"scenario".parse()?,
                comment: None,
                request_id: None,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn scheduled_app_id(f: &Fixture) -> Result<JobId> {
    let id = sqlx::query_scalar(
        "SELECT id FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND state = 'scheduled'",
    )
    .bind(f.target(STARTER).target.repository_id)
    .bind(ARCH)
    .bind(APP)
    .fetch_one(f.pool())
    .await?;
    Ok(JobId::new(id))
}

async fn cancellation(pool: &PgPool, job: JobId) -> Result<(String, Option<String>, bool)> {
    Ok(sqlx::query_as(
        "SELECT state, cancel_mode, cancel_requested_at IS NOT NULL FROM build_jobs WHERE id = $1",
    )
    .bind(job.get())
    .fetch_one(pool)
    .await?)
}

async fn claim_job(queue: &PgBuildJobQueue, arch: &Arch, job: JobId) -> Result<Option<JobLease>> {
    let claims = queue
        .claim_matching(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: arch.clone(),
                host_arch: arch.clone(),
                session_id: "refresh-race".into(),
            },
            1,
            Duration::from_secs(60),
            RACE_WORKER,
            &mut MatchCursor::default(),
            |candidate| candidate.id == job,
        )
        .await?;
    Ok(claims.into_iter().next().map(|claim| claim.item.lease))
}

async fn blocked_backend(pool: &PgPool, blocker: i32) -> Result<i32> {
    loop {
        if let Some(pid) = sqlx::query_scalar(
            "SELECT pid FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(blocker)
        .fetch_optional(pool)
        .await?
        {
            return Ok(pid);
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_missing_versioned_provider_is_persisted_without_parsing_status_details() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Missing:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
            BuildRequires: absent >= 2
"#,
    )
    .await?;
    let checked = f.check("Missing").await?;
    let package = "app".parse()?;
    let input = diagnostic_input(&checked.state, "app")?;
    let mut conn = f.pool().acquire().await?;
    let evidence = read_decision(&mut conn, &f.target("Missing").target, &package, &input)
        .await?
        .context("missing provider evidence")?;
    assert_eq!(evidence.code, PackageCode::Unresolvable);
    assert_eq!(
        evidence.reasons,
        [SchedulerReason::MissingProvider {
            capability: "absent".to_owned(),
            constraint: Some(">= 2".to_owned()),
        }]
    );
    assert_eq!(evidence.job, None);
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn repeated_imports_during_checks_never_block_job_creation() -> Result<()> {
    let mut f = Fixture::start("busy").await?;
    let consumer: MultibuildName = CONSUMER.parse()?;
    let work: MultibuildName = WORK.parse()?;
    assert_eq!(f.check(BUSY).await?.created, PROVIDERS.len() + 1);
    f.import(f.claim(BUSY, WORK).await?, BuildOutcome::Succeeded)
        .await?;

    for provider in PROVIDERS {
        // An independent rebuild must make progress even while one of the
        // consumer's providers imports atomically inside every check.
        let mut tx = f.pool().begin().await?;
        PgBuildMeta
            .delete_many(&mut tx, &f.target(BUSY).target, std::slice::from_ref(&work))
            .await?;
        tx.commit().await?;
        f.race_import(
            BUSY,
            f.claim(BUSY, provider).await?,
            binary(&format!("{provider}-lib"), provider, CHANGED_HDR),
        );
        let checked = f.check(BUSY).await?;
        assert_eq!(
            checked.stale,
            BTreeSet::from([ConflictCause::Generation, ConflictCause::Producers]),
            "importing {provider}",
        );
        assert_eq!(
            checked.created, 1,
            "independent job during {provider} import"
        );
        assert!(checked.state.dirty);
        assert_eq!(
            checked.state.packstatus.packages[&consumer].code,
            PackageCode::Blocked,
            "consumer must wait for {provider}'s new binary",
        );
        assert!(
            f.events("repo.finished").await?.is_empty(),
            "completion during {provider} import",
        );
        f.import(f.claim(BUSY, WORK).await?, BuildOutcome::Succeeded)
            .await?;
    }

    let ready = f.check(BUSY).await?;
    assert!(ready.stale.is_empty());
    assert_eq!(
        ready.created, 1,
        "all providers settled; enqueue the consumer"
    );
    f.import(f.claim(BUSY, CONSUMER).await?, BuildOutcome::Succeeded)
        .await?;
    assert_eq!(f.check(BUSY).await?.created, 0);
    f.assert_expected(BUSY, "finished").await?;
    assert_eq!(
        f.events("repo.finished").await?,
        [f.finished_event(BUSY, None)]
    );
    f.check(BUSY).await?;
    assert_eq!(f.events("repo.finished").await?.len(), 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn in_flight_dependency_import_is_attributed_and_consumer_stays_blocked() -> Result<()> {
    let mut f = Fixture::start("rebuild").await?;
    let project = "Local";
    let consumer: MultibuildName = CONSUMER.parse()?;
    assert_eq!(f.check(project).await?.created, 1);
    let lease = f.claim(project, "provider").await?;
    f.race_import(
        project,
        lease,
        binary("provider-lib", "provider", CHANGED_HDR),
    );

    let checked = f.check(project).await?;
    assert!(checked.stale.contains(&ConflictCause::Producers));
    let status = &checked.state.packstatus.packages[&consumer];
    assert_eq!(status.code, PackageCode::Blocked);
    assert_eq!(status.details.as_deref(), Some("provider-lib"));
    assert_eq!(checked.created, 0);
    assert_eq!(f.job_count(project).await?, 1);

    let clean = f.check(project).await?;
    assert!(clean.stale.is_empty());
    assert_eq!(clean.created, 1);
    assert_consumer_pins_replacement(&f, project, "provider-lib", "provider").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn replaced_binary_of_idle_producer_retries() -> Result<()> {
    let mut f = Fixture::start("rebuild").await?;
    let project = "Local";
    assert_eq!(f.check(project).await?.created, 1);
    f.import_binary(
        project,
        f.claim(project, "provider").await?,
        binary("provider-lib", "provider", HDR),
        RepositoryFormat::Rpm,
    )
    .await?;
    f.race_replace_solv(project, binary("provider-lib", "provider", CHANGED_HDR));

    assert_producer_conflict(&mut f, project).await?;
    assert_eq!(
        f.job_count(project).await?,
        1,
        "the stale consumer job was not queued"
    );
    let clean = f.check(project).await?;
    assert!(clean.stale.is_empty());
    assert_eq!(clean.created, 1);
    assert_consumer_pins_replacement(&f, project, "provider-lib", "provider").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn new_job_using_replaced_binary_retries() -> Result<()> {
    let mut f = Fixture::start("policies").await?;
    let project = "Never";
    assert_eq!(f.check(project).await?.created, 2);
    f.import(f.claim(project, CONSUMER).await?, BuildOutcome::Succeeded)
        .await?;
    f.change_source(project, CONSUMER).await?;
    let lease = f.claim(project, "producer").await?;
    f.race_import(project, lease, binary("chain-lib", "producer", CHANGED_HDR));

    assert_producer_conflict(&mut f, project).await?;
    assert_eq!(
        f.job_count(project).await?,
        2,
        "the new job would use the old binary"
    );
    let clean = f.check(project).await?;
    assert!(clean.stale.is_empty());
    assert_eq!(clean.created, 1);
    assert_consumer_pins_replacement(&f, project, "chain-lib", "producer").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn remote_debian_rebuild_blocks_by_header_source_and_pins_actual_producer() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Upstream:
    config: "Type: dsc"
    packages:
      wrapper:
        files:
          wrapper.dsc: |
            Format: 3.0 (quilt)
            Source: libfoo
            Version: 1-2
  Downstream:
    config: "Type: dsc"
    paths: [Upstream]
    packages:
      consumer:
        files:
          consumer.dsc: |
            Format: 3.0 (quilt)
            Source: consumer
            Version: 1-2
            Build-Depends: libfoo-dev
"#,
    )
    .await?;
    let upstream = "Upstream";
    let downstream = "Downstream";
    let producer = "wrapper";
    let source = "libfoo";
    let dependency = "libfoo-dev";
    let consumer: MultibuildName = CONSUMER.parse()?;
    let deb = |digest| {
        let mut info = binary(dependency, source, digest);
        info.arch = "all".into();
        info
    };

    assert_eq!(f.check(upstream).await?.created, 1);
    f.import_binary(
        upstream,
        f.claim(upstream, producer).await?,
        deb(HDR),
        RepositoryFormat::Debian,
    )
    .await?;
    f.change_source(upstream, producer).await?;
    let rebuilding = f.check(upstream).await?;
    assert_eq!(rebuilding.created, 1);
    assert_eq!(
        rebuilding.state.lastcheck.context("upstream checkpoint")?["notready"],
        serde_json::json!([source])
    );

    let blocked = f.check(downstream).await?;
    assert_eq!(blocked.created, 0);
    let status = &blocked.state.packstatus.packages[&consumer];
    assert_eq!(status.code, PackageCode::Blocked);
    assert_eq!(status.details.as_deref(), Some(dependency));
    assert_eq!(f.job_count(downstream).await?, 0);
    let input = diagnostic_input(&blocked.state, CONSUMER)?;
    let mut conn = f.pool().acquire().await?;
    let evidence = read_decision(&mut conn, &f.target(downstream).target, &consumer, &input)
        .await?
        .context("remote blocker evidence")?;
    assert_eq!(
        evidence.reasons,
        [SchedulerReason::BlockedBy {
            repository_id: f.target(upstream).target.repository_id,
            package: producer.parse()?,
        }]
    );
    drop(conn);

    f.import_binary(
        upstream,
        f.claim(upstream, producer).await?,
        deb(CHANGED_HDR),
        RepositoryFormat::Debian,
    )
    .await?;
    assert_eq!(
        f.check(upstream).await?.state.state,
        RepoStateCode::Finished
    );
    let unblocked = f.check(downstream).await?;
    assert_eq!(unblocked.created, 1);
    let next = diagnostic_input(&unblocked.state, CONSUMER)?;
    assert_eq!(next.rev, input.rev);
    assert_ne!(next.version, input.version, "dependency inputs changed");
    let info = scheduled_buildinfo(&f, downstream, CONSUMER).await?;
    let dep = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some(dependency))
        .context("scheduled job must pin the upstream Debian dependency")?;
    assert_eq!(
        dep.package.as_ref().map(MultibuildName::as_str),
        Some(producer)
    );
    assert_eq!(
        dep.binary.as_ref().map(|file| file.as_str()),
        Some("libfoo-dev_1-2_all.deb")
    );
    assert_eq!(
        dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
        Some(CHANGED_HDR)
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn startup_rpm_that_solves_but_has_no_indexed_object_is_unresolvable() -> Result<()> {
    const KERNEL: &str = "kernel-obs-build";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Inputs:
    config: "Type: spec"
  Starter:
    config: "VMinstall: kernel-obs-build"
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
"#,
    )
    .await?;
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Rpm);
    let mut rpm = binary(KERNEL, KERNEL, HDR);
    rpm.path = Some(format!("{KERNEL}.rpm"));
    let repo = pool.repo_from_data("Inputs", &[rpm])?;
    f.override_solv("Inputs", Some(&pool.solv_bytes(repo)?));

    let checked = f.check(STARTER).await?;
    let app: MultibuildName = APP.parse()?;
    let status = &checked.state.packstatus.packages[&app];
    assert_eq!(status.code, PackageCode::Unresolvable);
    assert_eq!(
        status.details.as_deref(),
        Some("pre/vminstall RPMs have no indexed object: kernel-obs-build")
    );
    assert_eq!(f.job_count(STARTER).await?, 0);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn startup_rpm_replacement_retries_and_refreshes_even_with_the_same_header() -> Result<()> {
    const INPUTS: &str = "Inputs";
    const KERNEL: &str = "kernel-obs-build";
    const FIRST_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const NEXT_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Inputs:
    config: "Type: spec"
    binaries:
      kernel-obs-build: {}
  Starter:
    config: "VMinstall: kernel-obs-build"
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
"#,
    )
    .await?;
    let selection =
        |sha: &str| -> Result<_> { Ok((binary(KERNEL, KERNEL, HDR), Some(sha.parse()?))) };
    f.race_rpm_selection(INPUTS, vec![selection(FIRST_SHA)?]);
    assert_producer_conflict(&mut f, STARTER).await?;
    assert_eq!(f.job_count(STARTER).await?, 0);

    let assert_pin = |info: BuildInfo, sha: &str| -> Result<()> {
        let [dep] = info.build_dependencies.as_slice() else {
            anyhow::bail!("expected one startup dependency");
        };
        assert_eq!(dep.name.as_deref(), Some(KERNEL));
        assert_eq!(dep.vminstall, Some(true));
        assert_eq!(dep.hdrmd5.as_ref().map(|md5| md5.as_str()), Some(HDR));
        assert_eq!(
            dep.annotation
                .as_deref()
                .and_then(|value| value.strip_prefix("obsr-buildtime-rpm-sha256:")),
            Some(sha)
        );
        Ok(())
    };
    assert_eq!(f.check(STARTER).await?.created, 1);
    let old = scheduled_app_id(&f).await?;
    assert_pin(scheduled_buildinfo(&f, STARTER, APP).await?, FIRST_SHA)?;

    f.update_rpm_selection(INPUTS, [selection(NEXT_SHA)?])
        .await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    let queue = PgBuildJobQueue::new(f.db.db());
    assert!(claim_job(&queue, &f.epoch.arch, old).await?.is_none());
    let claim = f
        .claim_assignment(STARTER, APP)
        .await?
        .context("claim refreshed job")?;
    assert_ne!(claim.lease.job.id, old);
    assert_pin(xml::from_str(&claim.buildinfo)?, NEXT_SHA)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn uploaded_dependency_in_search_path_retries_and_uses_header_without_source() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let project = "Starter";
    let upload_hdr = "11223344556677889900aabbccddeeff";
    f.race_upload("Inputs", binary("dep", "dep-source", upload_hdr));
    assert_producer_conflict(&mut f, project).await?;
    assert_eq!(f.job_count(project).await?, 0);

    let clean = f.check(project).await?;
    assert!(clean.stale.is_empty());
    assert_eq!(clean.created, 1);
    let info = scheduled_buildinfo(&f, project, "app").await?;
    let dep = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some("dep"))
        .context("scheduled job must pin the uploaded dependency")?;
    assert_eq!(
        dep.project.as_ref().map(|project| project.as_str()),
        Some("Inputs")
    );
    assert_eq!(dep.package, None);
    let filename = format!("dep-1-2.{ARCH}.rpm");
    assert_eq!(
        dep.binary.as_ref().map(|file| file.as_str()),
        Some(filename.as_str()),
        "the job must pin the physical upload filename, not its :full alias"
    );
    assert_eq!(
        dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
        Some(upload_hdr)
    );
    f.close().await;
    Ok(())
}

async fn assert_producer_conflict(f: &mut Fixture, project: &str) -> Result<()> {
    let err = f
        .check(project)
        .await
        .err()
        .context("expected a producer conflict")?;
    assert_eq!(
        err.downcast_ref::<CheckConflict>()
            .map(|conflict| conflict.cause),
        Some(ConflictCause::Producers),
        "{err:#}",
    );
    Ok(())
}

async fn assert_consumer_pins_replacement(
    f: &Fixture,
    project: &str,
    name: &str,
    producer: &str,
) -> Result<()> {
    let info = scheduled_buildinfo(f, project, CONSUMER).await?;
    let dep = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some(name))
        .with_context(|| format!("{project}/{CONSUMER} buildinfo does not pin {name}"))?;
    assert_eq!(
        dep.package.as_ref().map(MultibuildName::as_str),
        Some(producer)
    );
    let filename = format!("{name}-1-2.{ARCH}.rpm");
    assert_eq!(
        dep.binary.as_ref().map(|file| file.as_str()),
        Some(filename.as_str()),
        "the pinned producer's physical file must be used"
    );
    assert_eq!(
        dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
        Some(CHANGED_HDR)
    );
    Ok(())
}

async fn scheduled_buildinfo(f: &Fixture, project: &str, package: &str) -> Result<BuildInfo> {
    let buildinfo: String = sqlx::query_scalar(
        "SELECT buildinfo FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND state = 'scheduled'",
    )
    .bind(f.target(project).target.repository_id)
    .bind(ARCH)
    .bind(package)
    .fetch_one(f.pool())
    .await?;
    Ok(xml::from_str(&buildinfo)?)
}
