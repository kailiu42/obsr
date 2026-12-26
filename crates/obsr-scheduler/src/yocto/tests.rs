use anyhow::Context as _;
use obsr_db::build::{BuildError, prpa_state::PrpaState, scheduling::list_scheduling_targets};
use obsr_db::testing::{TestDb, terminate_advisory_lock_holder};
use obsr_db::yocto::{
    config::{self, NewYoctoConfig},
    domains,
    tasks::{self, Completion, LeasedTask, TaskKind},
};
use obsr_yocto::plan::{LayerSnapshot, PlanContext, parse_plan};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::leader::{Election, build_error};
use crate::runtime::fixtures::{Fixture, empty_storage};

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

    async fn status(&self, pool: &PgPool) -> Result<PrpaState> {
        let mut conn = pool.acquire().await?;
        PgPrpaState
            .load(&mut conn, &self.target.target)
            .await?
            .context("missing published repository status")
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
    let plan = installed.current_plan.context("plan installed")?;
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
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM build_jobs")
        .fetch_one(pool)
        .await?;
    assert_eq!(jobs, 0, "planning must not dispatch build jobs");
    drop(fixture);
    test.close().await;
    Ok(())
}
