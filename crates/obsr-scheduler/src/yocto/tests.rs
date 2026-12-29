use anyhow::Context as _;
use obsr_db::advisory;
use obsr_db::build::{
    BuildError, ReaperEpoch, Target,
    jobs::{
        BuildJobRepository, BuildJobState, CancelMode, JobAttempt, JobLease, PgBuildJobQueue,
        PgBuildJobs, YoctoBuildJob, YoctoCommit, yocto_control_jobs,
    },
    prpa_state::PrpaState,
    scheduling::list_scheduling_targets,
};
use obsr_db::leader::LeaderElector;
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::{
    meta::FlagSpec,
    projects::{PgProjects, ProjectRepository},
};
use obsr_db::testing::{TestDb, expire_build_job_lease, terminate_advisory_lock_holder};
use obsr_db::yocto::{
    check_rules,
    config::{self, NewYoctoConfig},
    domains, rebuilds,
    tasks::{self, Completion, LeasedTask, TaskKind},
};
use obsr_model::events::{AbortMode, RepoAbortJob, RepoAbortV3, RepoFinishedV2};
use obsr_model::types::{Attempt, BuildOutcome, FlagKind, FlagState, JobId, LeaseId, Prpa};
use obsr_model::yocto::{
    LayerPath, YoctoBuildOutput, YoctoInputKind, YoctoInputRef, YoctoJobMode, YoctoModeReason,
};
use obsr_yocto::plan::{LayerSnapshot, PlanContext, parse_plan};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::core::lookat::Lookat;
use crate::events::abort_selected;
use crate::leader::{Election, build_error};
use crate::runtime::fixtures::{Fixture, empty_storage};
use crate::state::ArchState;

const CONFIG: &str = "\
version: 1
release: kirkstone
bitbake: { project: BitBake }
distro: poky
repositories: { standard: { machine: qemux86-64 } }
targets: [virtual/kernel]
";
const SOURCE_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FIRST_REVISION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NEXT_REVISION: &str = "cccccccccccccccccccccccccccccccccccccccc";
const DIGEST: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

struct Composition {
    target: SchedulingTarget,
    storage: StorageClient,
    options: YoctoOptions,
}

impl Composition {
    async fn new(pool: &PgPool, fixture: &Fixture) -> Result<Self> {
        let cache = tempfile::tempdir()?;
        let storage = empty_storage(cache.path())?;
        let mut tx = pool.begin().await?;
        let target = list_scheduling_targets(&mut tx, &fixture.target.arch)
            .await?
            .into_iter()
            .find(|target| target.target == fixture.target)
            .context("missing composition scheduling target")?;
        let domain = domains::create_domain(&mut tx, "scheduler-test", None).await?;
        projects::install_role(&mut tx, target.project_id, YoctoRole::Composition).await?;
        projects::set_domain(&mut tx, target.project_id, Some(domain.id)).await?;
        config::commit(
            &mut tx,
            target.project_id,
            NewYoctoConfig {
                content: CONFIG,
                user_login: &"scheduler".parse()?,
                comment: None,
            },
        )
        .await?;

        let mut core_snapshot_id = None;
        for (name, role) in [("Core", YoctoRole::Layer), ("BitBake", YoctoRole::Bitbake)] {
            let project: i64 = sqlx::query_scalar(
                "INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT $1, src_shard_id, repo_shard_id FROM projects WHERE id = $2 RETURNING id",
            )
            .bind(name)
            .bind(target.project_id)
            .fetch_one(&mut *tx)
            .await?;
            projects::install_role(&mut tx, project, role).await?;
            projects::set_domain(&mut tx, project, Some(domain.id)).await?;
            // These immutable snapshots represent the already-synced source trees.
            let snapshot: i64 = sqlx::query_scalar(
                "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
                 VALUES ($1, $2, '', $3) RETURNING id",
            )
            .bind(project)
            .bind(SOURCE_COMMIT)
            .bind(DIGEST)
            .fetch_one(&mut *tx)
            .await?;
            if role == YoctoRole::Bitbake {
                sqlx::query(
                    "UPDATE yocto_projects SET current_snapshot_id = $2 WHERE project_id = $1",
                )
                .bind(project)
                .bind(snapshot)
                .execute(&mut *tx)
                .await?;
            } else {
                core_snapshot_id = Some(snapshot);
            }
        }
        tx.commit().await?;

        let core_snapshot_id = core_snapshot_id.context("seed bundled oe-core snapshot")?;
        let image = || -> Result<ExecutorImage> {
            Ok(ExecutorImage {
                digest: DIGEST.parse()?,
                core_project: "Core".parse()?,
                core_snapshot_id,
                core_commit: SOURCE_COMMIT.parse()?,
            })
        };
        Ok(Self {
            target,
            storage,
            options: YoctoOptions {
                cache: CacheClient::builder("https://cache.test")?.build()?,
                credential: ServiceToken::new(cache.path().join("unused-token")),
                images: ExecutorImages {
                    kirkstone: image()?,
                    scarthgap: image()?,
                },
                autorev_interval: Duration::from_secs(600),
                autorev_overrides: BTreeMap::new(),
                precise_overrides: BTreeMap::new(),
                max_batch_rounds: 3,
                download_probe_concurrency: 16,
                fetch_attempts: 3,
            },
        })
    }

    async fn check(
        &self,
        pool: &PgPool,
        epoch: &SchedulerEpoch,
    ) -> Result<(Option<PrpaStateUpdate>, Recheck)> {
        match check(
            pool,
            &self.storage,
            Some(&self.options),
            epoch,
            &self.target,
        )
        .await?
        {
            Check::Composition { update, next } => Ok((update, next)),
            _ => anyhow::bail!("the composition must not run the traditional scheduler"),
        }
    }

    async fn snapshot(&self, pool: &PgPool) -> Result<Snapshot> {
        let mut conn = pool.acquire().await?;
        planning::snapshot(&mut conn, &self.target.target)
            .await?
            .context("missing durable planning state")
    }

    async fn set_config(&self, pool: &PgPool, content: &str) -> Result<()> {
        let mut tx = pool.begin().await?;
        config::commit(
            &mut tx,
            self.target.project_id,
            NewYoctoConfig {
                content,
                user_login: &"scheduler".parse()?,
                comment: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn status(&self, pool: &PgPool) -> Result<PrpaState> {
        let mut conn = pool.acquire().await?;
        PgPrpaState
            .load(&mut conn, &self.target.target)
            .await?
            .context("missing published repository status")
    }

    fn dispatcher<'a>(
        &'a self,
        pool: &'a PgPool,
        epoch: &'a SchedulerEpoch,
    ) -> dispatch::Dispatch<'a> {
        dispatch::Dispatch {
            pool,
            options: &self.options,
            epoch,
            target: &self.target,
        }
    }

    async fn job(&self, pool: &PgPool) -> Result<YoctoBuildJob> {
        let mut conn = pool.acquire().await?;
        let jobs = yocto_control_jobs(&mut conn, &self.target.target, None, 2).await?;
        let [job] = jobs.as_slice() else {
            anyhow::bail!("expected one live batch, got {}", jobs.len());
        };
        PgBuildJobs
            .yocto_job(&mut conn, job.job.id)
            .await?
            .context("missing batch")
    }
}

async fn claim(tx: &mut PgTransaction<'_>, kind: TaskKind) -> Result<LeasedTask> {
    tasks::claim(tx, kind, 1, Duration::from_secs(30))
        .await?
        .pop()
        .context("missing queued worker task")
}

async fn complete(pool: &PgPool, kind: TaskKind, completion: Completion<'_>) -> Result<LeasedTask> {
    let mut tx = pool.begin().await?;
    let task = claim(&mut tx, kind).await?;
    tasks::complete(&mut tx, task.lease, completion).await?;
    tx.commit().await?;
    Ok(task)
}

async fn age_receipt(pool: &PgPool, task_id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE yocto_tasks SET updated_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(task_id)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn static_composition_resolves_once_then_does_not_poll() -> Result<()> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let composition = Composition::new(pool, &fixture).await?;

    let (queued, next) = composition.check(pool, &fixture.epoch).await?;
    assert_eq!(
        queued.context("queued resolve")?.state,
        RepoStateCode::Scheduling,
    );
    assert_eq!(next, Recheck::Recover);
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
    );
    let resolved = complete(
        pool,
        TaskKind::Resolve,
        Completion::Succeeded(&json!({"schema_version": 1, "revisions": {}})),
    )
    .await?;
    let (queued, next) = composition.check(pool, &fixture.epoch).await?;
    assert_eq!(
        queued.context("queued plan")?.state,
        RepoStateCode::Scheduling,
    );
    assert_eq!(next, Recheck::Recover);
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
    );
    let failed = complete(
        pool,
        TaskKind::Plan,
        Completion::Failed(&json!({"code": "missing_provider", "message": "virtual/kernel"})),
    )
    .await?;
    let (installed, next) = composition.check(pool, &fixture.epoch).await?;
    let installed = installed.context("installed plan result")?;
    assert_eq!(installed.state, RepoStateCode::from("unresolvable"));
    assert_eq!(next, Recheck::Recover);
    age_receipt(pool, resolved.lease.task_id).await?;

    for _ in 0..2 {
        assert_eq!(
            composition.check(pool, &fixture.epoch).await?,
            (None, Recheck::Idle),
        );
    }
    let state = composition.snapshot(pool).await?;
    assert!(
        state.active_resolve.is_none(),
        "a static input must not poll even when due"
    );
    assert!(!state.resolve_consumable);
    assert_eq!(
        state
            .completed_resolve
            .context("original resolve receipt")?
            .receipt
            .task_id,
        resolved.lease.task_id,
    );
    assert_eq!(
        state.current_plan.context("installed plan")?.task_id,
        failed.lease.task_id,
    );
    assert_eq!(composition.status(pool).await?.content, installed);
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn unusable_composition_is_idle_and_failed_resolve_recovers_once() -> Result<()> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let mut composition = Composition::new(pool, &fixture).await?;

    let result = check(
        pool,
        &composition.storage,
        None,
        &fixture.epoch,
        &composition.target,
    )
    .await?;
    let Check::Composition {
        update: Some(update),
        next: Recheck::Idle,
    } = result
    else {
        anyhow::bail!("a composition without planner options must publish a failure and go idle");
    };
    assert_eq!(update.state, RepoStateCode::Broken);

    composition.options.autorev_interval = Duration::ZERO;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?.1,
        Recheck::Recover,
    );
    let failed = complete(
        pool,
        TaskKind::Resolve,
        Completion::Failed(&json!({"code": "missing_provider"})),
    )
    .await?;
    let (update, next) = composition.check(pool, &fixture.epoch).await?;
    assert_eq!(
        update.context("consumed failed resolve")?.state,
        RepoStateCode::from("unresolvable"),
    );
    assert_eq!(next, Recheck::Recover);

    age_receipt(pool, failed.lease.task_id).await?;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Idle),
    );
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn autorev_poll_preserves_unchanged_result_and_successor_plans_changed_receipt() -> Result<()>
{
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let composition = Composition::new(pool, &fixture).await?;
    let original = json!({"schema_version": 1, "revisions": {"linux-yocto": FIRST_REVISION}});

    composition
        .check(pool, &fixture.epoch)
        .await?
        .0
        .context("queued resolve")?;
    let initial = complete(pool, TaskKind::Resolve, Completion::Succeeded(&original)).await?;
    composition
        .check(pool, &fixture.epoch)
        .await?
        .0
        .context("queued first plan")?;
    complete(
        pool,
        TaskKind::Plan,
        Completion::Failed(&json!({"code": "missing_provider", "message": "virtual/kernel"})),
    )
    .await?;
    composition
        .check(pool, &fixture.epoch)
        .await?
        .0
        .context("installed first plan result")?;
    let before = composition.snapshot(pool).await?;
    let published = composition.status(pool).await?;
    assert_eq!(published.content.state, RepoStateCode::from("unresolvable"));

    age_receipt(pool, initial.lease.task_id).await?;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
    );
    let repeated = complete(pool, TaskKind::Resolve, Completion::Succeeded(&original)).await?;
    assert_ne!(repeated.lease.task_id, initial.lease.task_id);
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
        "an unchanged receipt was still consumed",
    );
    let (update, next) = composition.check(pool, &fixture.epoch).await?;
    assert!(update.is_none());
    assert!(matches!(
        next,
        Recheck::PollAfter(remaining)
            if !remaining.is_zero() && remaining <= composition.options.autorev_interval
    ));
    let unchanged = composition.snapshot(pool).await?;
    assert_eq!(unchanged.state, before.state);
    assert_eq!(unchanged.effective, before.effective);
    assert_eq!(unchanged.current_plan, before.current_plan);
    assert!(
        unchanged.active_resolve.is_none(),
        "the fresh receipt must restart the poll interval"
    );
    assert_eq!(composition.status(pool).await?, published);

    age_receipt(pool, repeated.lease.task_id).await?;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
    );
    let changed = json!({"schema_version": 1, "revisions": {"linux-yocto": NEXT_REVISION}});
    let polled = complete(pool, TaskKind::Resolve, Completion::Succeeded(&changed)).await?;
    let observed = composition.snapshot(pool).await?;
    let receipt = observed
        .completed_resolve
        .as_ref()
        .context("persisted change")?;
    assert_eq!(receipt.receipt.task_id, polled.lease.task_id);
    assert!(observed.resolve_consumable);
    let mut fixed = ContextInputs::deserialize(&receipt.input.inputs)?;
    fixed.revisions = BTreeMap::from([("linux-yocto".into(), NEXT_REVISION.parse()?)]);
    let fixed_digest = fixed.digest()?;
    let fixed_value = serde_json::to_value(&fixed)?;
    let action = InputAction::Resolved {
        receipt: receipt.receipt,
        input: Input {
            digest: &fixed_digest,
            inputs: &fixed_value,
        },
    };

    let name = SchedulerEpoch::election_name(&fixture.target.arch);
    assert!(
        terminate_advisory_lock_holder(&test, "leader", &name)
            .await?
            .is_some()
    );
    let election = Election::new(test.db(), &fixture.target.arch);
    let shutdown = CancellationToken::new();
    let successor = tokio::time::timeout(
        Duration::from_secs(6),
        election.acquire("replacement", &shutdown),
    )
    .await??
    .context("successor did not acquire leadership")?;
    let stale = reconcile(
        pool,
        &fixture.epoch,
        &composition.target,
        Some(observed.clone()),
        action,
        None,
        None,
    )
    .await
    .err()
    .context("old leader unexpectedly consumed the change")?;
    assert!(
        matches!(build_error(&stale), Some(BuildError::Fenced)),
        "unexpected stale scheduler error: {stale:#}"
    );
    assert_eq!(composition.snapshot(pool).await?, observed);
    assert_eq!(composition.status(pool).await?, published);

    let (scheduling, next) = composition.check(pool, &successor.epoch).await?;
    let scheduling = scheduling.context("queued changed plan from persisted receipt")?;
    assert_eq!(scheduling.state, RepoStateCode::Scheduling);
    assert_eq!(next, Recheck::Recover);
    let stale = reconcile(
        pool,
        &successor.epoch,
        &composition.target,
        Some(observed),
        action,
        None,
        None,
    )
    .await?;
    assert!(matches!(
        stale,
        Check::Composition {
            update: None,
            next: Recheck::Recover,
        },
    ));
    assert_eq!(
        composition.check(pool, &successor.epoch).await?,
        (None, Recheck::Recover),
    );
    let after = composition.snapshot(pool).await?;
    assert_eq!(
        after.state.requested_generation,
        before.state.requested_generation + 1
    );
    assert_eq!(
        after.current_plan, before.current_plan,
        "keep the installed result until its replacement completes"
    );
    assert!(!after.resolve_consumable);
    let mut worker = pool.begin().await?;
    let plan = claim(&mut worker, TaskKind::Plan).await?;
    let context = tasks::context(&mut worker, plan.context_id)
        .await?
        .context("frozen plan inputs")?;
    assert_eq!(context.digest, fixed_digest);
    assert_eq!(context.inputs["revisions"], changed["revisions"]);
    worker.rollback().await?;

    drop(successor);
    drop(fixture);
    test.close().await;
    Ok(())
}

#[test]
fn poll_deadline_uses_remaining_time_and_handles_clock_skew_and_overflow() -> Result<()> {
    let interval = Duration::from_secs(60);
    let now = OffsetDateTime::from_unix_timestamp(159)? + time::Duration::milliseconds(250);
    assert_eq!(
        poll_remaining(100, now, interval),
        Duration::from_millis(750),
    );
    let now = OffsetDateTime::from_unix_timestamp(160)?;
    assert_eq!(poll_remaining(100, now, interval), Duration::ZERO);
    assert_eq!(poll_remaining(161, now, interval), Duration::from_secs(61));
    assert_eq!(poll_remaining(i64::MIN, now, interval), Duration::ZERO);
    assert_eq!(poll_remaining(i64::MAX, now, Duration::MAX), Duration::MAX);
    Ok(())
}

#[test]
fn planner_and_recipe_statuses_do_not_publish_runner_diagnostics() {
    let private = "https://alice:secret@example.test/repo?token=secret";
    for (code, expected, details) in [
        (
            "missing_provider",
            RepoStateCode::from("unresolvable"),
            "BitBake could not resolve a target",
        ),
        (
            "missing_target",
            RepoStateCode::from("unresolvable"),
            "BitBake could not resolve a target",
        ),
        (private, RepoStateCode::Broken, "BitBake planning failed"),
    ] {
        let status = planner_failure(&json!({"code": code, "message": private}));
        assert_eq!(status.state, expected);
        assert_eq!(status.details.as_deref(), Some(details));
    }
    let missing = package_status(Some(&YoctoSkipReason::MissingProvider {
        provider: private.into(),
    }));
    assert_eq!(missing.code, PackageCode::Unresolvable);
    assert_eq!(
        missing.details.as_deref(),
        Some("BitBake could not resolve a target")
    );
    let excluded = package_status(Some(&YoctoSkipReason::Excluded {
        details: private.into(),
    }));
    assert_eq!(excluded.code, PackageCode::Excluded);
    assert_eq!(excluded.details.as_deref(), Some("Excluded by BitBake"));
}

#[tokio::test]
async fn planner_recovery_installs_validated_units_once_and_rejects_a_late_attempt() -> Result<()> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let composition = Composition::new(pool, &fixture).await?;
    composition.check(pool, &fixture.epoch).await?;
    complete(
        pool,
        TaskKind::Resolve,
        Completion::Succeeded(&json!({"schema_version": 1, "revisions": {}})),
    )
    .await?;
    composition.check(pool, &fixture.epoch).await?;

    let mut tx = pool.begin().await?;
    let crashed = claim(&mut tx, TaskKind::Plan).await?;
    tx.commit().await?;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover),
    );

    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE yocto_tasks SET lease_expires_at = clock_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(crashed.lease.task_id)
    .execute(&mut *tx)
    .await?;
    assert_eq!(tasks::reap_expired(&mut tx, 1).await?, 1);
    let replacement = claim(&mut tx, TaskKind::Plan).await?;
    assert_eq!(crashed.lease.task_id, replacement.lease.task_id);
    assert_ne!(crashed.lease.attempt, replacement.lease.attempt);
    let blob = DIGEST.parse()?;
    let stats = json!({"target_overrides": {"virtual/kernel": "linux-yocto"}});
    let planned = Completion::Planned {
        blob_sha256: &blob,
        stats: &stats,
    };
    assert!(matches!(
        tasks::complete(&mut tx, crashed.lease, planned).await,
        Err(tasks::TaskError::LeaseLost)
    ));
    tasks::complete(&mut tx, replacement.lease, planned).await?;
    tx.commit().await?;

    let recipe = "meta/linux.bb";
    let context = PlanContext {
        layers: BTreeMap::from([(
            "Core".parse()?,
            LayerSnapshot {
                commit: SOURCE_COMMIT.parse()?,
                regular_files: [recipe.parse()?].into(),
            },
        )]),
        targets: ["virtual/kernel".into()].into(),
        target_overrides: BTreeMap::from([("virtual/kernel".into(), "linux-yocto".parse()?)]),
        ..PlanContext::default()
    };
    let attribution = json!({"direct":[{"kind":"file","layer":"Core","path":recipe}]});
    let report = json!({"schema_version": 1, "units": [{
        "unit": "linux-yocto", "pn": "linux-yocto", "kind": "recipe", "layer": "Core",
        "recipe_path": recipe, "signature": DIGEST, "reason": attribution,
    }]});
    let validated = parse_plan(&serde_json::to_vec(&report)?, &context)?;
    for _ in 0..2 {
        let result = install(
            pool.begin().await?,
            &fixture.epoch,
            &composition.target,
            replacement.lease.task_id,
            &blob,
            &validated,
        )
        .await?;
        assert!(matches!(
            result,
            Check::Composition {
                update: Some(_),
                next: Recheck::Recover,
            },
        ));
    }
    let installed = composition.snapshot(pool).await?;
    let plan = installed.current_plan.as_ref().context("plan installed")?;
    assert!(installed.ready_plan.is_none());
    let units: Vec<Value> =
        sqlx::query_scalar("SELECT reason FROM yocto_plan_units WHERE plan_id = $1")
            .bind(plan.id)
            .fetch_all(pool)
            .await?;
    assert_eq!(units, [attribution]);
    let plan_count: i64 = sqlx::query_scalar("SELECT count(*) FROM yocto_plans WHERE task_id = $1")
        .bind(replacement.lease.task_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(
        plan_count, 1,
        "exact receipt replay does not duplicate plans"
    );
    let state = composition.status(pool).await?;
    assert_eq!(
        state.content.packstatus.packages[&"linux-yocto".parse::<MultibuildName>()?].code,
        PackageCode::Scheduled
    );
    let frozen = frozen_context(pool, &installed).await?;
    composition
        .dispatcher(pool, &fixture.epoch)
        .run(
            &installed,
            frozen.clone(),
            &validated,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let job = composition.job(pool).await?;
    assert_eq!(job.package_name, "_yocto_build:0");
    assert_eq!(job.task_spec.plan_id, plan.id);
    assert_eq!(job.task_spec.mode, YoctoJobMode::Batch);
    assert_eq!(
        job.task_spec.mode_reason,
        Some(YoctoModeReason::PreciseDisabled)
    );
    let execution = job.task_spec.execution.context("frozen job execution")?;
    assert_eq!(execution.context_digest, frozen.digest()?);
    assert_eq!(execution.targets, frozen.targets);
    assert_eq!(execution.executor_image, frozen.executor_image);
    assert_eq!(execution.bitbake.project, frozen.bitbake.project);
    assert_eq!(execution.bitbake.snapshot_id, frozen.bitbake.snapshot_id);
    assert_eq!(execution.bitbake.commit, frozen.bitbake.commit);
    assert_eq!(execution.core_project, frozen.core_project);
    assert_eq!(execution.machine, frozen.machine);
    assert_eq!(execution.distro, frozen.distro);
    assert_eq!(execution.domain_chain, [frozen.domain_id]);
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover)
    );
    assert_eq!(composition.job(pool).await?.job, job.job);
    drop(fixture);
    test.close().await;
    Ok(())
}

async fn frozen_context(pool: &PgPool, view: &Snapshot) -> Result<ContextInputs> {
    let mut conn = pool.acquire().await?;
    let id = view
        .effective
        .as_ref()
        .context("missing effective context")?
        .input
        .id;
    let context = tasks::context(&mut conn, id)
        .await?
        .context("missing immutable context")?;
    Ok(ContextInputs::deserialize(context.inputs)?)
}

async fn initialize(
    pool: &PgPool,
    composition: &Composition,
    epoch: &SchedulerEpoch,
) -> Result<()> {
    composition.check(pool, epoch).await?;
    complete(
        pool,
        TaskKind::Resolve,
        Completion::Succeeded(&json!({"schema_version": 1, "revisions": {}})),
    )
    .await?;
    composition.check(pool, epoch).await?;
    Ok(())
}

fn planned_unit(name: &str, pn: &str, depends: &[&str]) -> Value {
    json!({
        "unit": name, "pn": pn, "kind": "recipe", "layer": "Core",
        "recipe_path": "meta/linux.bb", "signature": DIGEST, "dependencies": depends,
    })
}

async fn install_fixture_plan(
    pool: &PgPool,
    composition: &Composition,
    epoch: &SchedulerEpoch,
    units: Vec<Value>,
) -> Result<(Snapshot, ValidatedPlan)> {
    let blob = DIGEST.parse()?;
    let stats = json!({"target_overrides": {"virtual/kernel": "kernel"}});
    let task = complete(
        pool,
        TaskKind::Plan,
        Completion::Planned {
            blob_sha256: &blob,
            stats: &stats,
        },
    )
    .await?;
    let bindings = PlanContext {
        layers: BTreeMap::from([(
            "Core".parse()?,
            LayerSnapshot {
                commit: SOURCE_COMMIT.parse()?,
                regular_files: ["meta/linux.bb".parse()?].into(),
            },
        )]),
        targets: ["virtual/kernel".into()].into(),
        target_overrides: BTreeMap::from([("virtual/kernel".into(), "kernel".parse()?)]),
        ..PlanContext::default()
    };
    let report = json!({"schema_version": 1, "units": units});
    let plan = parse_plan(&serde_json::to_vec(&report)?, &bindings)?;
    install(
        pool.begin().await?,
        epoch,
        &composition.target,
        task.lease.task_id,
        &blob,
        &plan,
    )
    .await?;
    Ok((composition.snapshot(pool).await?, plan))
}

async fn assign(pool: &PgPool, id: JobId) -> Result<JobLease> {
    let (attempt, lease): (i32, i64) = sqlx::query_as(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = attempt + 1, lease_expires_at = clock_timestamp() + interval '1 minute',
             session_id = 'worker', worker_id = 'worker', host_arch = arch, dispatched_at = clock_timestamp()
         WHERE id = $1 AND state = 'scheduled' AND attempt < max_attempts RETURNING attempt, lease_id",
    ).bind(id.get()).fetch_one(pool).await?;
    let lease = JobLease {
        job: JobAttempt {
            id,
            attempt: Attempt::new(u32::try_from(attempt)?),
        },
        lease_id: LeaseId::new(u64::try_from(lease)?),
    };
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;
    Ok(lease)
}

async fn package_check_rule(
    tx: &mut PgTransaction<'_>,
    target: &SchedulingTarget,
    name: &str,
    state: FlagState,
) -> Result<()> {
    let package = name.parse()?;
    check_rules::lock_package(tx, target.project_id, &package)
        .await?
        .replace(&[FlagSpec {
            kind: FlagKind::Check,
            state,
            repository: Some(target.repository.clone()),
            arch: Some(target.target.arch.clone()),
        }])
        .await?;
    Ok(())
}

#[tokio::test]
async fn precise_wave_waits_for_every_job_before_replanning() -> Result<()> {
    use std::collections::BTreeSet;

    use obsr_db::yocto::views::{self, WaveFilter};
    use obsr_yocto::wave::PreciseLimits;
    use results::{YoctoAppliedUnit, YoctoImportStart};

    async fn probe(
        _: &YoctoOptions,
        domains: &[i64],
        paths: BTreeSet<&LayerPath>,
    ) -> Result<dispatch::Downloads> {
        Ok(dispatch::Downloads {
            inputs: paths
                .into_iter()
                .map(|path| {
                    Ok(YoctoInputRef {
                        domain: domains[0],
                        kind: YoctoInputKind::Download,
                        path: path.to_string(),
                        sha256: DIGEST.parse()?,
                    })
                })
                .collect::<Result<_>>()?,
            missing: BTreeSet::new(),
        })
    }

    async fn invalid_probe(
        options: &YoctoOptions,
        domains: &[i64],
        paths: BTreeSet<&LayerPath>,
    ) -> Result<dispatch::Downloads> {
        let mut downloads = probe(options, domains, paths).await?;
        let tool = downloads
            .inputs
            .iter()
            .find(|input| input.path == "tool.tar")
            .context("tool download")?
            .clone();
        downloads.inputs.push(tool);
        Ok(downloads)
    }

    async fn settle(
        pool: &PgPool,
        target: &Target,
        job: &YoctoBuildJob,
        units: &[(&str, &str)],
    ) -> Result<()> {
        let lease = assign(pool, job.job.id).await?;
        let report: YoctoBuildOutput = serde_json::from_value(json!({
            "schema_version": 1,
            "units": units.iter().map(|(unit, signature)| json!({
                "unit": unit,
                "status": {"code": "succeeded", "actual_signature": signature}
            })).collect::<Vec<_>>()
        }))?;
        let mut tx = pool.begin().await?;
        PgBuildJobs
            .commit_yocto_result(
                &mut tx,
                job.repo_shard_id,
                lease,
                YoctoCommit {
                    outcome: &BuildOutcome::Succeeded,
                    manifest: &[],
                    output: Some(&report),
                    telemetry: None,
                    resolution: None,
                },
            )
            .await?;
        tx.commit().await?;
        let mut tx = pool.begin().await?;
        let YoctoImportStart::Pending(import) = results::begin_import(
            &mut tx,
            job.repo_shard_id,
            target,
            lease.job,
            lease.lease_id,
            &report,
        )
        .await?
        else {
            anyhow::bail!("first import should not replay");
        };
        let applied = units
            .iter()
            .map(|(unit, signature)| {
                Ok::<_, anyhow::Error>(YoctoAppliedUnit {
                    unit: unit.parse()?,
                    state: YoctoResultState::Succeeded,
                    actual_signature: Some(signature.parse()?),
                    details: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        import.apply(&applied, &[]).await?;
        tx.commit().await?;
        Ok(())
    }

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let epoch = &fixture.epoch;
    let mut composition = Composition::new(pool, &fixture).await?;
    composition.options.precise_overrides.insert(
        Prp::new(
            composition.target.project.clone(),
            composition.target.repository.clone(),
        ),
        PreciseLimits {
            max_waves: 2,
            ..PreciseLimits::default()
        },
    );
    let target = &composition.target.target;
    let dispatch = composition.dispatcher(pool, epoch);
    let units = || {
        let mut base = planned_unit("base", "base", &[]);
        base["missing_sstate"] = json!(["do_compile"]);
        base["downloads"] = json!([
            {"filename": "base.tar", "source_uri": "https://example.test/base.tar"}
        ]);
        let mut tool = planned_unit("tool:native", "tool-native", &[]);
        tool["downloads"] = json!([
            {"filename": "tool.tar", "source_uri": "https://example.test/tool.tar"}
        ]);
        vec![
            planned_unit("kernel", "linux", &["glib-2.0", "shared-mime-info"]),
            planned_unit("glib-2.0", "glib-2.0", &["base", "tool:native"]),
            base,
            tool,
            // Kirkstone projects out glib-2.0's runtime SPDX edge to
            // shared-mime-info but keeps the reverse build-provider edge.
            planned_unit("shared-mime-info", "shared-mime-info", &["glib-2.0"]),
        ]
    };
    composition.check(pool, epoch).await?;
    let first_resolve = complete(
        pool,
        TaskKind::Resolve,
        Completion::Succeeded(&json!({
            "schema_version": 1, "revisions": {"base": FIRST_REVISION}
        })),
    )
    .await?;
    composition.check(pool, epoch).await?;
    let (initial, plan) = install_fixture_plan(pool, &composition, epoch, units()).await?;
    dispatch
        .run(
            &initial,
            frozen_context(pool, &initial).await?,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;
    let batch = composition.job(pool).await?;
    assert_eq!(batch.task_spec.mode, YoctoJobMode::Batch);
    assert_eq!(
        batch.task_spec.mode_reason,
        Some(YoctoModeReason::ColdStart)
    );
    settle(
        pool,
        target,
        &batch,
        &[
            ("base", DIGEST),
            ("tool:native", DIGEST),
            ("glib-2.0", DIGEST),
            ("kernel", DIGEST),
            ("shared-mime-info", DIGEST),
        ],
    )
    .await?;
    composition.check(pool, epoch).await?;
    let (confirmed, plan) = install_fixture_plan(pool, &composition, epoch, units()).await?;
    dispatch
        .run(
            &confirmed,
            frozen_context(pool, &confirmed).await?,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;

    age_receipt(pool, first_resolve.lease.task_id).await?;
    composition.check(pool, epoch).await?;
    complete(
        pool,
        TaskKind::Resolve,
        Completion::Succeeded(&json!({
            "schema_version": 1, "revisions": {"base": NEXT_REVISION}
        })),
    )
    .await?;
    composition.check(pool, epoch).await?;
    let next_signature = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let mut changed = units();
    for unit in &mut changed[..4] {
        unit["signature"] = json!(next_signature);
    }
    for root in &mut changed[2..4] {
        root["reason"] = json!({
            "direct": [{"kind": "file", "layer": "Core", "path": "meta/linux.bb"}]
        });
    }
    changed[3]["missing_sstate"] = json!(["do_compile"]);
    let (view, plan) = install_fixture_plan(pool, &composition, epoch, changed.clone()).await?;
    let input = frozen_context(pool, &view).await?;
    dispatch
        .run(&view, input.clone(), &plan, Recheck::Idle, invalid_probe)
        .await?;
    let mut conn = pool.acquire().await?;
    assert!(
        yocto_control_jobs(&mut conn, target, None, 10)
            .await?
            .is_empty()
    );
    drop(conn);
    let rejected = composition.status(pool).await?.content;
    for unit in ["base", "tool:native"] {
        let status = &rejected.packstatus.packages[&unit.parse::<MultibuildName>()?];
        assert_eq!(status.code, PackageCode::Failed);
        assert_eq!(
            status.details.as_deref(),
            Some("invalid Yocto job specification")
        );
    }
    dispatch
        .run(
            &composition.snapshot(pool).await?,
            input,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;
    let mut conn = pool.acquire().await?;
    let jobs = yocto_control_jobs(&mut conn, target, None, 10).await?;
    assert_eq!(jobs.len(), 2);
    let mut precise = BTreeMap::new();
    for entry in jobs {
        let job = PgBuildJobs
            .yocto_job(&mut conn, entry.job.id)
            .await?
            .context("precise job")?;
        assert_eq!(job.task_spec.mode, YoctoJobMode::Precise);
        let members = results::job_units(&mut conn, job.job.id).await?;
        let [member] = members.as_slice() else {
            anyhow::bail!("precise job must have one member");
        };
        precise.insert(member.unit.to_string(), job);
    }
    assert_eq!(
        precise.keys().map(String::as_str).collect::<Vec<_>>(),
        ["base", "tool:native"]
    );
    for (unit, pn, path) in [
        ("base", "base", "base.tar"),
        ("tool:native", "tool-native", "tool.tar"),
    ] {
        let job = &precise[unit];
        assert_eq!(
            job.task_spec
                .execution
                .as_ref()
                .context("execution")?
                .targets,
            [pn]
        );
        assert!(job.task_spec.ignore_sstate.is_empty());
        assert!(job.task_spec.check_disabled_units.is_empty());
        let [input] = job.task_spec.inputs.as_slice() else {
            anyhow::bail!("precise job must only freeze its own download");
        };
        assert_eq!(input.path, path);
    }
    drop(conn);
    settle(pool, target, &precise["base"], &[("base", next_signature)]).await?;
    composition.check(pool, epoch).await?;
    let mut conn = pool.acquire().await?;
    let waves = views::plan_waves(
        &mut conn,
        composition.target.project_id,
        target,
        &WaveFilter {
            after: None,
            limit: 10,
        },
    )
    .await?;
    assert_eq!(waves[0].mode, Some(YoctoJobMode::Precise));
    assert_eq!(waves[0].settled_jobs, 1);
    assert!(waves[0].elapsed.is_none());
    drop(conn);
    assert!(!composition.snapshot(pool).await?.plan_active);
    settle(
        pool,
        target,
        &precise["tool:native"],
        &[("tool:native", next_signature)],
    )
    .await?;
    composition.check(pool, epoch).await?;
    let mut conn = pool.acquire().await?;
    let waves = views::plan_waves(
        &mut conn,
        composition.target.project_id,
        target,
        &WaveFilter {
            after: None,
            limit: 10,
        },
    )
    .await?;
    assert_eq!(waves[0].settled_jobs, 2);
    assert!(waves[0].elapsed.is_some());
    assert_eq!(waves[1].mode, Some(YoctoJobMode::Batch));
    assert!(waves[1].elapsed.is_some());
    drop(conn);
    assert!(composition.snapshot(pool).await?.plan_active);
    changed[3]["missing_sstate"] = json!([]);
    let (follow_up, plan) =
        install_fixture_plan(pool, &composition, epoch, changed.clone()).await?;
    let context = frozen_context(pool, &follow_up).await?;
    let probe_with_check_change =
        async |options: &YoctoOptions, domains: &[i64], paths: BTreeSet<&LayerPath>| {
            let mut tx = pool.begin().await?;
            package_check_rule(
                &mut tx,
                &composition.target,
                "shared-mime-info",
                FlagState::Disable,
            )
            .await?;
            tx.commit().await?;
            probe(options, domains, paths).await
        };
    // A rule becoming effective between the precise selection and commit
    // must not disappear from the frozen job's policy or consume a wave.
    dispatch
        .run(
            &follow_up,
            context.clone(),
            &plan,
            Recheck::Idle,
            probe_with_check_change,
        )
        .await?;
    let mut conn = pool.acquire().await?;
    assert!(
        yocto_control_jobs(&mut conn, target, None, 10)
            .await?
            .is_empty()
    );
    drop(conn);
    // Reconstruct the dispatcher; progress and wave counts must come from PG.
    composition
        .dispatcher(pool, epoch)
        .run(
            &composition.snapshot(pool).await?,
            context,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;
    let job = composition.job(pool).await?;
    assert_eq!(job.task_spec.mode, YoctoJobMode::Batch);
    assert_eq!(
        job.task_spec.mode_reason,
        Some(YoctoModeReason::PreciseDisabled)
    );
    assert_eq!(
        job.task_spec
            .execution
            .as_ref()
            .context("execution")?
            .targets,
        ["virtual/kernel"]
    );
    assert_eq!(
        job.task_spec.check_disabled_units,
        ["shared-mime-info".parse::<MultibuildName>()?]
    );
    let mut conn = pool.acquire().await?;
    let members = results::job_units(&mut conn, job.job.id).await?;
    assert!(
        !members
            .iter()
            .any(|member| member.unit.as_str() == "shared-mime-info")
    );
    drop(conn);
    settle(
        pool,
        target,
        &job,
        &[("glib-2.0", next_signature), ("kernel", next_signature)],
    )
    .await?;
    composition.check(pool, epoch).await?;

    let (converged, plan) = install_fixture_plan(pool, &composition, epoch, changed).await?;
    dispatch
        .run(
            &converged,
            frozen_context(pool, &converged).await?,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;
    let state = composition.status(pool).await?.content;
    assert_eq!(state.state, RepoStateCode::Finished);
    assert!(
        state
            .packstatus
            .packages
            .values()
            .all(|pkg| pkg.code == PackageCode::Succeeded)
    );
    let mut conn = pool.acquire().await?;
    let context_id = converged.effective.context("effective context")?.input.id;
    let rounds = plans::dispatch_history(&mut conn, target, context_id)
        .await?
        .rounds
        .context("dispatch history")?;
    assert_eq!(
        (rounds.precise_waves, rounds.batch_rounds, rounds.fell_back),
        (1, 1, true)
    );
    drop(conn);
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn fetch_is_queued_once_and_a_failed_fetch_does_not_prevent_the_batch() -> Result<()> {
    use std::collections::BTreeSet;

    async fn probe(
        _: &YoctoOptions,
        domains: &[i64],
        paths: BTreeSet<&LayerPath>,
    ) -> Result<dispatch::Downloads> {
        assert_eq!(
            paths.iter().map(|path| path.as_str()).collect::<Vec<_>>(),
            [
                "missing-dependency.tar",
                "missing.tar",
                "present.tar",
                "uninative/checksum/tool.tar",
            ],
        );
        assert_eq!(domains.len(), 2);
        Ok(dispatch::Downloads {
            inputs: vec![YoctoInputRef {
                domain: domains[1],
                kind: YoctoInputKind::Download,
                path: "present.tar".into(),
                sha256: DIGEST.parse()?,
            }],
            missing: [
                "missing-dependency.tar".into(),
                "missing.tar".into(),
                "uninative/checksum/tool.tar".into(),
            ]
            .into(),
        })
    }

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let composition = Composition::new(pool, &fixture).await?;
    initialize(pool, &composition, &fixture.epoch).await?;
    let mut kernel = planned_unit("kernel", "linux-yocto", &["boot:native"]);
    kernel["missing_sstate"] = json!(["do_compile"]);
    kernel["downloads"] = json!([
        {"filename": "present.tar", "source_uri": "https://example.test/present.tar"},
        {"filename": "missing.tar", "source_uri": "https://example.test/missing.tar"},
    ]);
    let mut boot = planned_unit("boot:native", "boot-native", &[]);
    boot["missing_sstate"] = json!(["do_compile"]);
    boot["downloads"] = json!([
        {"filename": "missing-dependency.tar", "source_uri": "https://example.test/boot.tar"},
        {"filename": "uninative/checksum/tool.tar", "source_uri": "https://example.test/tool.tar"},
    ]);
    let (installed, plan) =
        install_fixture_plan(pool, &composition, &fixture.epoch, vec![kernel, boot]).await?;
    let input = frozen_context(pool, &installed).await?;
    let mut tx = pool.begin().await?;
    let parent = domains::create_domain(&mut tx, "cache-parent", None).await?;
    domains::set_parent(&mut tx, input.domain_id, Some(parent.id)).await?;
    tx.commit().await?;
    let dispatch = composition.dispatcher(pool, &fixture.epoch);
    dispatch
        .run(&installed, input.clone(), &plan, Recheck::Idle, probe)
        .await?;
    let status = composition.status(pool).await?;
    let pkg = &status.content.packstatus.packages[&"kernel".parse::<MultibuildName>()?];
    assert_eq!(pkg.code, PackageCode::Blocked);
    assert_eq!(pkg.details.as_deref(), Some("waiting for fetch"));
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover)
    );
    let mut tx = pool.begin().await?;
    let fetch = claim(&mut tx, TaskKind::Fetch).await?;
    tx.commit().await?;
    assert_eq!(
        composition.check(pool, &fixture.epoch).await?,
        (None, Recheck::Recover)
    );
    let mut tx = pool.begin().await?;
    tasks::complete(
        &mut tx,
        fetch.lease,
        Completion::Failed(&json!({"code":"fetch_failed"})),
    )
    .await?;
    sqlx::query(
        "INSERT INTO flags (project_id, kind, state, position)
         VALUES ($1, 'check', 'disable', 0)",
    )
    .bind(composition.target.project_id)
    .execute(&mut *tx)
    .await?;
    // The rule belongs to the logical mother, not the virtual target or BitBake PN.
    package_check_rule(&mut tx, &composition.target, "kernel", FlagState::Enable).await?;
    tx.commit().await?;
    dispatch
        .run(&installed, input.clone(), &plan, Recheck::Idle, probe)
        .await?;
    let job = composition.job(pool).await?;
    assert_eq!(job.task_spec.inputs.len(), 1);
    assert_eq!(job.task_spec.inputs[0].path, "present.tar");
    assert_eq!(job.task_spec.inputs[0].sha256.as_str(), DIGEST);
    assert_eq!(job.task_spec.inputs[0].domain, parent.id);
    assert_eq!(
        job.task_spec.check_disabled_units,
        ["boot:native".parse::<MultibuildName>()?]
    );
    assert_eq!(
        job.task_spec.execution.context("execution")?.domain_chain,
        [input.domain_id, parent.id]
    );
    let mut tx = pool.begin().await?;
    assert!(
        tasks::claim(&mut tx, TaskKind::Fetch, 1, Duration::from_secs(30))
            .await?
            .is_empty()
    );
    tx.rollback().await?;
    let mut tx = pool.begin().await?;
    package_check_rule(&mut tx, &composition.target, "boot", FlagState::Enable).await?;
    tx.commit().await?;
    assert_eq!(
        composition.job(pool).await?.task_spec.check_disabled_units,
        ["boot:native".parse::<MultibuildName>()?]
    );
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn oversized_inputs_fail_the_batch_without_enqueueing() -> Result<()> {
    use std::collections::BTreeSet;

    async fn probe(
        _: &YoctoOptions,
        domains: &[i64],
        _: BTreeSet<&LayerPath>,
    ) -> Result<dispatch::Downloads> {
        let sha256: Sha256 = DIGEST.parse()?;
        // Distinct sstate keys whose paths alone exceed the 16 MiB wire limit.
        let inputs = (0..120_000)
            .map(|id| YoctoInputRef {
                domain: domains[0],
                kind: YoctoInputKind::Sstate,
                path: format!(
                    "00/00/sstate:linux-yocto:qemux86_64-poky-linux:6.1.0:r0:qemux86_64:11:{id:064x}_package_write_rpm.tar.zst"
                ),
                sha256: sha256.clone(),
            })
            .collect();
        Ok(dispatch::Downloads {
            inputs,
            missing: BTreeSet::new(),
        })
    }

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let epoch = &fixture.epoch;
    let composition = Composition::new(pool, &fixture).await?;
    initialize(pool, &composition, epoch).await?;
    let (view, plan) = install_fixture_plan(
        pool,
        &composition,
        epoch,
        vec![
            planned_unit("kernel", "linux-yocto", &["boot"]),
            planned_unit("boot", "boot", &[]),
        ],
    )
    .await?;
    composition
        .dispatcher(pool, epoch)
        .run(
            &view,
            frozen_context(pool, &view).await?,
            &plan,
            Recheck::Idle,
            probe,
        )
        .await?;

    let target = &composition.target.target;
    let enqueued: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND kind = 'yocto_build')",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(pool)
    .await?;
    assert!(!enqueued);
    let state = composition.status(pool).await?.content;
    for unit in ["kernel", "boot"] {
        let status = &state.packstatus.packages[&unit.parse::<MultibuildName>()?];
        assert_eq!(status.code, PackageCode::Failed);
        assert_eq!(
            status.details.as_deref(),
            Some("exceeds worker message limit")
        );
    }
    assert!(
        state
            .lastcheck
            .context("missing lastcheck")?
            .get("yocto_job_id")
            .is_none()
    );
    drop(fixture);
    test.close().await;
    Ok(())
}

fn partial_plan() -> Vec<Value> {
    vec![
        planned_unit(
            "kernel",
            "linux-yocto",
            &["boot", "broken:board", "adapter"],
        ),
        planned_unit("boot", "boot", &[]),
        planned_unit("broken:board", "broken", &[]),
        planned_unit("adapter", "adapter", &[]),
    ]
}

async fn publication_key(
    pool: &PgPool,
    project: i64,
    expires_at: Option<OffsetDateTime>,
) -> Result<i64> {
    let mut tx = pool.begin().await?;
    let key = PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(project),
            &NewSigningKey {
                fingerprint: SOURCE_COMMIT,
                algorithm: "RSA",
                key_size: 4096,
                user_id: "fixture",
                public_key: "fixture",
                ssl_certificate: None,
                expires_at,
            },
            &WrappedSecret::new("fixture".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;
    Ok(key.id)
}

async fn publication_flag(
    pool: &PgPool,
    target: &SchedulingTarget,
    disabled: Option<FlagKind>,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    let mut meta = PgProjects.load_meta(&mut tx, target.project_id).await?;
    meta.children.flags = disabled
        .map(|kind| FlagSpec {
            kind,
            state: FlagState::Disable,
            repository: (kind != FlagKind::Access).then(|| target.repository.clone()),
            arch: (kind != FlagKind::Access).then(|| target.target.arch.clone()),
        })
        .into_iter()
        .collect();
    PgProjects
        .replace_meta(&mut tx, target.project_id, &meta)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn publication_events(pool: &PgPool) -> Result<Vec<RepoFinishedV2>> {
    let rows: Vec<(i16, Value)> = sqlx::query_as(
        "SELECT version, payload FROM events WHERE kind = 'repo.finished' ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(version, value)| {
            assert_eq!(version, 2);
            Ok(serde_json::from_value(value)?)
        })
        .collect()
}

#[tokio::test]
async fn settled_targets_announce_each_generation_with_exact_attempt_provenance() -> Result<()> {
    use results::{YoctoAppliedUnit, YoctoImportStart};

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let epoch = &fixture.epoch;
    let composition = Composition::new(pool, &fixture).await?;
    let target = &composition.target.target;
    let project = composition.target.project_id;
    let dispatch = composition.dispatcher(pool, epoch);
    let units = || {
        vec![
            planned_unit("kernel", "linux", &["boot"]),
            planned_unit("boot", "boot", &["base"]),
            planned_unit("base", "base", &[]),
        ]
    };
    initialize(pool, &composition, epoch).await?;
    let mut initial_units = units();
    initial_units[0]["signature"] = json!(format!("{:064x}", 1));
    let (view, plan) = install_fixture_plan(pool, &composition, epoch, initial_units).await?;
    let input = frozen_context(pool, &view).await?;
    let source_plan = view.current_plan.as_ref().context("original plan")?;
    dispatch
        .run(
            &view,
            input.clone(),
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let job = composition.job(pool).await?;
    let lease = assign(pool, job.job.id).await?;
    let key = publication_key(pool, project, None).await?;
    assert!(matches!(
        dispatch
            .run(
                &view,
                input,
                &plan,
                Recheck::Idle,
                dispatch::probe_downloads
            )
            .await?,
        Check::Composition {
            update: None,
            next: Recheck::Recover,
        },
    ));
    assert!(publication_events(pool).await?.is_empty());
    let report: YoctoBuildOutput = serde_json::from_value(json!({"schema_version":1,"units":[
        {"unit":"base","status":{"code":"succeeded","actual_signature":DIGEST}},
        {"unit":"boot","status":{"code":"succeeded","actual_signature":DIGEST}},
        {"unit":"kernel","status":{"code":"succeeded","actual_signature":DIGEST}}
    ]}))?;
    let mut tx = pool.begin().await?;
    PgBuildJobs
        .commit_yocto_result(
            &mut tx,
            job.repo_shard_id,
            lease,
            YoctoCommit {
                outcome: &BuildOutcome::Succeeded,
                manifest: &[],
                output: Some(&report),
                telemetry: None,
                resolution: None,
            },
        )
        .await?;
    tx.commit().await?;
    let mut tx = pool.begin().await?;
    let YoctoImportStart::Pending(import) = results::begin_import(
        &mut tx,
        job.repo_shard_id,
        target,
        lease.job,
        lease.lease_id,
        &report,
    )
    .await?
    else {
        anyhow::bail!("first import should not replay");
    };
    import
        .apply(
            &[
                YoctoAppliedUnit {
                    unit: "base".parse()?,
                    state: YoctoResultState::Succeeded,
                    actual_signature: Some(DIGEST.parse()?),
                    details: None,
                },
                YoctoAppliedUnit {
                    unit: "boot".parse()?,
                    state: YoctoResultState::Succeeded,
                    actual_signature: Some(DIGEST.parse()?),
                    details: None,
                },
                YoctoAppliedUnit {
                    unit: "kernel".parse()?,
                    // Its actual signature doesn't match the pinned plan.
                    state: YoctoResultState::Finished,
                    actual_signature: Some(DIGEST.parse()?),
                    details: None,
                },
            ],
            &[],
        )
        .await?;
    tx.commit().await?;
    composition.check(pool, epoch).await?;
    assert!(publication_events(pool).await?.is_empty());

    let (view, plan) = install_fixture_plan(pool, &composition, epoch, units()).await?;
    let input = frozen_context(pool, &view).await?;
    let check = || {
        dispatch.run(
            &view,
            input.clone(),
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
    };
    for kind in [
        FlagKind::Publish,
        FlagKind::Access,
        FlagKind::BinaryDownload,
    ] {
        publication_flag(pool, &composition.target, Some(kind)).await?;
        check().await?;
        let lastcheck = composition
            .status(pool)
            .await?
            .content
            .lastcheck
            .context("plan")?;
        assert!(lastcheck.get("publication").is_none(), "{kind}");
        assert!(publication_events(pool).await?.is_empty(), "{kind}");
    }
    publication_flag(pool, &composition.target, None).await?;
    publication_key(pool, project, Some(OffsetDateTime::UNIX_EPOCH)).await?;
    check().await?;
    assert!(publication_events(pool).await?.is_empty());
    let current_key = publication_key(pool, project, None).await?;
    assert_ne!(key, current_key);

    let mut replay = pool.begin().await?;
    assert!(matches!(
        results::begin_import(
            &mut replay,
            job.repo_shard_id,
            target,
            lease.job,
            lease.lease_id,
            &report,
        )
        .await?,
        YoctoImportStart::Replay
    ));
    let serializes = async {
        // Wait until the scheduler is actually contending on the import lock.
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_locks
             WHERE locktype = 'advisory' AND NOT granted
               AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
        )
        .fetch_one(&mut *replay)
        .await?
        {}
        advisory::xact_lock(
            &mut replay,
            "publish-request",
            &target.repository_id.to_string(),
        )
        .await?;
        replay.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(check(), serializes)
    })
    .await??;
    check().await?;
    let first = composition.status(pool).await?.content;
    assert_eq!(first.state, RepoStateCode::Finished);
    let first = first.lastcheck.context("settled plan")?;
    let first = &first["publication"];
    let expected_event = RepoFinishedV2::new(
        Prpa::new(
            composition.target.project.clone(),
            composition.target.repository.clone(),
            target.arch.clone(),
        ),
        target.repository_id.try_into()?,
        None,
    );
    assert_eq!(
        publication_events(pool).await?,
        std::slice::from_ref(&expected_event)
    );
    assert_eq!(first["key"]["id"], current_key);
    assert_eq!(first["targets"]["virtual/kernel"]["state"], "succeeded");
    assert!(first["targets"].get("boot").is_none());
    assert!(first.get("feed").is_none());
    let origin = &first["targets"]["virtual/kernel"]["origin"];
    assert_eq!(
        *origin,
        json!({
            "plan_id": source_plan.id,
            "context_digest": source_plan.context_digest,
            "job": lease.job.id,
            "attempt": lease.job.attempt,
            "signature": DIGEST,
        }),
    );

    composition
        .set_config(pool, &CONFIG.replace("distro: poky", "distro: poky-next"))
        .await?;
    initialize(pool, &composition, epoch).await?;
    check().await?;
    assert_eq!(
        publication_events(pool).await?,
        std::slice::from_ref(&expected_event)
    );
    let (next, plan) = install_fixture_plan(pool, &composition, epoch, units()).await?;
    dispatch
        .run(
            &next,
            frozen_context(pool, &next).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let next = composition
        .status(pool)
        .await?
        .content
        .lastcheck
        .context("new plan")?;
    let next = &next["publication"];
    assert!(next["input_generation"].as_i64() > first["input_generation"].as_i64());
    assert_eq!(next["policy_digest"], first["policy_digest"]);
    assert_eq!(next["context"]["distro"], "poky-next");
    assert_eq!(next["targets"]["virtual/kernel"]["origin"], *origin);
    assert_eq!(
        next["contexts"][source_plan.context_digest.as_str()]["distro"],
        "poky"
    );
    assert_eq!(
        publication_events(pool).await?,
        [expected_event.clone(), expected_event.clone()]
    );

    composition
        .set_config(
            pool,
            &format!(
                "{CONFIG}conf: 'PACKAGE_CLASSES = \"package_deb\"'\n\
                 feed: {{enabled: true, format: rpm}}\n"
            ),
        )
        .await?;
    initialize(pool, &composition, epoch).await?;
    let (feed_view, plan) = install_fixture_plan(pool, &composition, epoch, units()).await?;
    let input = frozen_context(pool, &feed_view).await?;
    assert_eq!(
        input.local_conf,
        "PACKAGE_CLASSES = \"package_deb\"\nPACKAGE_CLASSES = \"package_rpm\"\n"
    );
    // A newer config may arrive before the scheduler has reconciled it.
    composition
        .set_config(
            pool,
            &format!("{CONFIG}feed: {{enabled: false, format: ipk}}\n"),
        )
        .await?;
    let check_feed = || {
        dispatch.run(
            &feed_view,
            input.clone(),
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
    };
    check_feed().await?;
    check_feed().await?;
    assert_eq!(publication_events(pool).await?.len(), 3);

    // An existing same-generation checkpoint without feed evidence must be repaired.
    sqlx::query(
        "UPDATE prpa_state SET lastcheck = lastcheck #- '{publication,feed}'
         WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .execute(pool)
    .await?;
    check_feed().await?;
    let checkpoint = composition
        .status(pool)
        .await?
        .content
        .lastcheck
        .context("feed plan")?;
    let checkpoint = &checkpoint["publication"];
    assert_ne!(checkpoint["policy_digest"], next["policy_digest"]);
    let feed = &checkpoint["feed"];
    assert_eq!(feed["format"], "rpm");
    assert_eq!(feed["complete"], true);
    assert_eq!(feed["units"].as_object().context("closure")?.len(), 3);
    for name in ["base", "boot", "kernel"] {
        assert_eq!(feed["units"][name]["unit"], name);
        assert_eq!(feed["units"][name]["origin"], *origin);
    }
    assert_eq!(publication_events(pool).await?, vec![expected_event; 4]);
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn partial_import_preserves_failures_and_rebuild_can_bypass_the_round_cap() -> Result<()> {
    use results::{YoctoAppliedUnit, YoctoImportStart};

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let epoch = &fixture.epoch;
    let mut composition = Composition::new(pool, &fixture).await?;
    composition.options.max_batch_rounds = 1;
    composition
        .set_config(
            pool,
            &format!("{CONFIG}feed: {{enabled: true, format: ipk}}\n"),
        )
        .await?;
    publication_key(pool, composition.target.project_id, None).await?;
    let target = &composition.target.target;
    let dispatch = composition.dispatcher(pool, epoch);
    initialize(pool, &composition, epoch).await?;
    let (view, plan) = install_fixture_plan(pool, &composition, epoch, partial_plan()).await?;
    dispatch
        .run(
            &view,
            frozen_context(pool, &view).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let job = composition.job(pool).await?;
    assert_eq!(
        job.task_spec
            .execution
            .as_ref()
            .context("worker context")?
            .local_conf,
        "PACKAGE_CLASSES = \"package_ipk\"\n"
    );
    let lease = assign(pool, job.job.id).await?;
    let (building, _) = composition.check(pool, epoch).await?;
    assert_eq!(
        building.context("building projection")?.packstatus.packages
            [&"kernel".parse::<MultibuildName>()?]
            .code,
        PackageCode::Building,
    );
    let actual = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let report: YoctoBuildOutput = serde_json::from_value(json!({"schema_version":1,"units":[
        {"unit":"boot","status":{"code":"succeeded","actual_signature":DIGEST}},
        {"unit":"adapter","status":{"code":"succeeded","actual_signature":actual}},
        {"unit":"broken:board","status":{"code":"failed"}},
        {"unit":"kernel","status":{"code":"blocked","dependency":"broken:board"}}
    ]}))?;
    let mut tx = pool.begin().await?;
    PgBuildJobs
        .cancel(&mut tx, epoch, lease.job, CancelMode::Kill)
        .await?;
    PgBuildJobs
        .commit_yocto_result(
            &mut tx,
            job.repo_shard_id,
            lease,
            YoctoCommit {
                outcome: &BuildOutcome::Failed,
                manifest: &[],
                output: Some(&report),
                telemetry: None,
                resolution: None,
            },
        )
        .await?;
    tx.commit().await?;
    let (finished, next) = composition.check(pool, epoch).await?;
    assert_eq!(next, Recheck::Recover);
    assert_eq!(
        finished
            .context("pending import projection")?
            .packstatus
            .packages[&"kernel".parse::<MultibuildName>()?]
            .code,
        PackageCode::Finished
    );
    assert!(
        !composition.snapshot(pool).await?.plan_active,
        "finished but unimported job still owns the wave"
    );

    let mut tx = pool.begin().await?;
    let YoctoImportStart::Pending(import) = results::begin_import(
        &mut tx,
        job.repo_shard_id,
        target,
        lease.job,
        lease.lease_id,
        &report,
    )
    .await?
    else {
        anyhow::bail!("first import should not replay");
    };
    let applied = [
        ("boot", YoctoResultState::Succeeded, Some(DIGEST)),
        ("adapter", YoctoResultState::Finished, Some(actual)),
        ("broken:board", YoctoResultState::Failed, None),
        ("kernel", YoctoResultState::Blocked, None),
    ]
    .into_iter()
    .map(|(unit, state, signature)| {
        Ok::<_, anyhow::Error>(YoctoAppliedUnit {
            unit: unit.parse()?,
            state,
            actual_signature: signature.map(str::parse).transpose()?,
            details: None,
        })
    })
    .collect::<Result<Vec<_>>>()?;
    import.apply(&applied, &[]).await?;
    tx.commit().await?;
    composition.check(pool, epoch).await?;
    let (replanned, plan) = install_fixture_plan(pool, &composition, epoch, partial_plan()).await?;
    let mut conn = pool.acquire().await?;
    let effective = replanned.effective.as_ref().context("effective context")?;
    assert_eq!(
        plans::dispatched_rounds(&mut conn, target, effective.input.id).await?,
        1
    );
    drop(conn);
    dispatch
        .run(
            &replanned,
            frozen_context(pool, &replanned).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let state = composition.status(pool).await?.content;
    let lastcheck = state.lastcheck.as_ref().context("finished plan")?;
    assert_eq!(state.state, RepoStateCode::Finished);
    assert_eq!(
        lastcheck["publication"]["targets"]["virtual/kernel"],
        json!({"unit": "kernel", "state": "blocked", "details": "waiting for adapter", "origin": null}),
    );
    let feed = &lastcheck["publication"]["feed"];
    assert_eq!(feed["format"], "ipk");
    assert_eq!(feed["complete"], false);
    assert_eq!(feed["units"]["boot"]["origin"]["job"], json!(job.job.id));
    for name in ["adapter", "broken:board", "kernel"] {
        assert!(feed["units"][name].is_object());
        assert!(feed["units"][name]["origin"].is_null());
    }
    for (name, code) in [
        ("boot", PackageCode::Succeeded),
        ("broken:board", PackageCode::Failed),
        ("adapter", PackageCode::Failed),
        ("kernel", PackageCode::Blocked),
    ] {
        assert_eq!(
            state.packstatus.packages[&name.parse::<MultibuildName>()?].code,
            code
        );
    }
    assert_eq!(
        state.packstatus.packages[&"adapter".parse::<MultibuildName>()?]
            .details
            .as_deref(),
        Some("batch did not converge"),
    );

    let forced = "broken:board".parse::<MultibuildName>()?;
    let mut tx = pool.begin().await?;
    rebuilds::request_rebuild(&mut tx, epoch, target, std::slice::from_ref(&forced)).await?;
    tx.commit().await?;
    composition.check(pool, epoch).await?;
    let (rebuild, plan) = install_fixture_plan(pool, &composition, epoch, partial_plan()).await?;
    dispatch
        .run(
            &rebuild,
            frozen_context(pool, &rebuild).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let forced_job = composition.job(pool).await?;
    assert_ne!(forced_job.job.id, job.job.id);
    assert_eq!(forced_job.task_spec.ignore_sstate, ["broken"]);
    let mut tx = pool.begin().await?;
    assert!(
        rebuilds::pending_rebuilds(&mut tx, target)
            .await?
            .is_empty()
    );
    rebuilds::request_rebuild(&mut tx, epoch, target, std::slice::from_ref(&forced)).await?;
    tx.commit().await?;
    composition.check(pool, epoch).await?;
    assert!(!composition.snapshot(pool).await?.plan_active);
    let mut tx = pool.begin().await?;
    assert_eq!(rebuilds::pending_rebuilds(&mut tx, target).await?.len(), 1);
    PgBuildJobs
        .cancel(&mut tx, epoch, forced_job.job, CancelMode::Kill)
        .await?;
    tx.commit().await?;
    settle::sweep(pool, epoch, |_| {}).await?;
    composition.check(pool, epoch).await?;
    assert!(
        composition.snapshot(pool).await?.plan_active,
        "queued cancellation leaves the later rebuild intact"
    );

    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn retry_and_leader_failover_defer_and_coalesce_planning() -> Result<()> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let composition = Composition::new(pool, &fixture).await?;
    initialize(pool, &composition, &fixture.epoch).await?;
    let (view, plan) = install_fixture_plan(
        pool,
        &composition,
        &fixture.epoch,
        vec![planned_unit("kernel", "linux", &[])],
    )
    .await?;
    let old_input = frozen_context(pool, &view).await?;
    composition
        .dispatcher(pool, &fixture.epoch)
        .run(
            &view,
            old_input,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    let job = composition.job(pool).await?;
    sqlx::query("UPDATE build_jobs SET max_attempts = 2 WHERE id = $1")
        .bind(job.job.id.get())
        .execute(pool)
        .await?;
    let first = assign(pool, job.job.id).await?;

    for distro in ["poky-v2", "poky-v3"] {
        let mut tx = pool.begin().await?;
        config::commit(
            &mut tx,
            composition.target.project_id,
            NewYoctoConfig {
                content: &CONFIG.replace("distro: poky", &format!("distro: {distro}")),
                user_login: &"scheduler".parse()?,
                comment: None,
            },
        )
        .await?;
        tx.commit().await?;
        composition.check(pool, &fixture.epoch).await?;
        complete(
            pool,
            TaskKind::Resolve,
            Completion::Succeeded(&json!({"schema_version": 1, "revisions": {}})),
        )
        .await?;
        composition.check(pool, &fixture.epoch).await?;
        assert!(!composition.snapshot(pool).await?.plan_active);
        assert_eq!(composition.job(pool).await?.job, first.job);
    }

    let election = LeaderElector::new(test.db());
    let reaper = election
        .acquire(ReaperEpoch::ELECTION_NAME, "test-reaper")
        .await?
        .context("reaper leadership")?;
    let reaper_epoch = ReaperEpoch {
        epoch: reaper.epoch(),
    };
    let queue = PgBuildJobQueue::new(test.db());
    assert!(expire_build_job_lease(pool, job.job.id).await?);
    assert_eq!(
        queue.reap(&reaper_epoch, &[first]).await?[0].state,
        BuildJobState::Scheduled
    );
    settle::sweep(pool, &fixture.epoch, |_| {
        panic!("a retry is not a settlement")
    })
    .await?;
    assert_eq!(composition.snapshot(pool).await?.state.settle_seq, 0);
    let retry = assign(pool, job.job.id).await?;
    assert!(expire_build_job_lease(pool, job.job.id).await?);
    assert_eq!(
        queue.reap(&reaper_epoch, &[retry]).await?[0].state,
        BuildJobState::Failed
    );

    let previous = fixture.epoch.clone();
    assert!(
        terminate_advisory_lock_holder(
            &test,
            "leader",
            &SchedulerEpoch::election_name(&previous.arch)
        )
        .await?
        .is_some()
    );
    let election = Election::new(test.db(), &previous.arch);
    let shutdown = CancellationToken::new();
    let successor = tokio::time::timeout(
        Duration::from_secs(6),
        election.acquire("successor", &shutdown),
    )
    .await??
    .context("scheduler leadership")?;
    assert!(matches!(
        settle::sweep(pool, &previous, |_| {}).await,
        Err(error) if matches!(build_error(&error), Some(BuildError::Fenced))
    ));
    let mut woken = Vec::new();
    settle::sweep(pool, &successor.epoch, |id| woken.push(id)).await?;
    assert_eq!(woken, [composition.target.target.repository_id]);
    settle::sweep(pool, &successor.epoch, |_| {
        panic!("settlement replay must not wake twice")
    })
    .await?;
    assert_eq!(composition.snapshot(pool).await?.state.settle_seq, 1);

    composition.check(pool, &successor.epoch).await?;
    let mut tx = pool.begin().await?;
    let queued = tasks::claim(&mut tx, TaskKind::Plan, 2, Duration::from_secs(30)).await?;
    let [queued] = queued.as_slice() else {
        anyhow::bail!("one successor plan must use the latest input");
    };
    let context = tasks::context(&mut tx, queued.context_id)
        .await?
        .context("new context")?;
    assert_eq!(context.inputs["distro"], "poky-v3");
    tx.rollback().await?;

    let mut kernel = planned_unit("kernel", "linux", &[]);
    kernel["signature"] = json!("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    let (next, plan) =
        install_fixture_plan(pool, &composition, &successor.epoch, vec![kernel]).await?;
    let result = composition
        .dispatcher(pool, &previous)
        .run(
            &next,
            frozen_context(pool, &next).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await;
    assert!(
        matches!(result, Err(error) if matches!(build_error(&error), Some(BuildError::Fenced)))
    );
    composition
        .dispatcher(pool, &successor.epoch)
        .run(
            &next,
            frozen_context(pool, &next).await?,
            &plan,
            Recheck::Idle,
            dispatch::probe_downloads,
        )
        .await?;
    assert_ne!(composition.job(pool).await?.job.id, job.job.id);

    drop(reaper);
    drop(successor);
    drop(fixture);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn kill_without_output_discard_and_missing_routes_are_settled() -> Result<()> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let fixture = Fixture::new(test.db()).await;
    let epoch = &fixture.epoch;
    let mut composition = Composition::new(pool, &fixture).await?;
    composition.options.max_batch_rounds = 4;
    let target = &composition.target.target;
    let dispatch = composition.dispatcher(pool, epoch);
    initialize(pool, &composition, epoch).await?;
    for (i, mode) in [
        Some((CancelMode::Kill, false)),
        Some((CancelMode::Kill, true)),
        Some((CancelMode::Discard, true)),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let mut kernel = planned_unit("kernel", "linux", &[]);
        kernel["signature"] = json!(format!("{:064x}", i + 1));
        let (view, plan) = install_fixture_plan(pool, &composition, epoch, vec![kernel]).await?;
        dispatch
            .run(
                &view,
                frozen_context(pool, &view).await?,
                &plan,
                Recheck::Idle,
                dispatch::probe_downloads,
            )
            .await?;
        let job = composition.job(pool).await?;
        if let Some((mode, assigned)) = mode {
            let lease = if assigned {
                Some(assign(pool, job.job.id).await?)
            } else {
                None
            };
            let mut tx = pool.begin().await?;
            if mode == CancelMode::Kill {
                let mut state = ArchState::default();
                state.reload(&mut tx, &epoch.arch).await?;
                let mut queue = Lookat::default();
                let prpa = Prpa::new(
                    composition.target.project.clone(),
                    composition.target.repository.clone(),
                    target.arch.clone(),
                );
                for (unit, matched) in [("other", false), ("kernel", true)] {
                    let event = RepoAbortV3::new(
                        prpa.clone(),
                        target.repository_id,
                        AbortMode::Kill,
                        vec![RepoAbortJob {
                            package: unit.parse()?,
                            job_id: job.job.id,
                        }],
                    );
                    abort_selected(&event, epoch, &state, &mut queue, &mut tx).await?;
                    assert_eq!(queue.pop(0), matched.then_some(target.repository_id));
                }
            }
            if let Some(lease) = lease
                && mode == CancelMode::Kill
            {
                PgBuildJobs
                    .commit_yocto_result(
                        &mut tx,
                        job.repo_shard_id,
                        lease,
                        YoctoCommit {
                            outcome: &BuildOutcome::Failed,
                            manifest: &[],
                            output: None,
                            telemetry: None,
                            resolution: None,
                        },
                    )
                    .await?;
            } else if let Some(lease) = lease {
                PgBuildJobs.cancel(&mut tx, epoch, lease.job, mode).await?;
                PgBuildJobs.release(&mut tx, lease).await?;
            } else {
                let cancelled = PgBuildJobs.yocto_job(&mut tx, job.job.id).await?;
                assert_eq!(
                    cancelled.map(|job| job.state),
                    Some(BuildJobState::Cancelled)
                );
            }
            tx.commit().await?;
        } else {
            sqlx::query(
                "UPDATE projects SET deleted_at = clock_timestamp() WHERE name = 'BitBake'",
            )
            .execute(pool)
            .await?;
            settle::preflight(pool, epoch, target).await?;
        }
        let mut woken = Vec::new();
        settle::sweep(pool, epoch, |id| woken.push(id)).await?;
        assert_eq!(woken, [target.repository_id]);
        assert_eq!(
            composition.snapshot(pool).await?.state.settle_seq,
            i64::try_from(i + 1)?
        );
        let mut conn = pool.acquire().await?;
        let history = results::unit_results(&mut conn, target).await?;
        assert_eq!(history[0].job.id, job.job.id);
        assert_eq!(history[0].result.state, YoctoResultState::Failed);
        assert!(!results::unsettled_job(&mut conn, target).await?);
        drop(conn);
        if mode.is_some() {
            composition.check(pool, epoch).await?;
        } else {
            assert_eq!(
                history[0].result.details.as_deref(),
                Some("Yocto build inputs or storage routes are unavailable")
            );
        }
    }
    drop(fixture);
    test.close().await;
    Ok(())
}
