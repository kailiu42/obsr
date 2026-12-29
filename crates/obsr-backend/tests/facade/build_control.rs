use std::num::NonZeroU32;
use std::pin::pin;

use anyhow::{Context, Result};
use obsr_backend::{
    BuildControl, BuildControlAction, BuildControlQuery, ControlExecution, ItemOutcome, ResultQuery,
};
use obsr_db::build::ReaperEpoch;
use obsr_db::build::jobs::{BuildJobState, JobLease, NewYoctoBuildJob};
use obsr_db::build::meta::{
    BuildMeta, BuildMetaContents, BuildMetaRepository, PgBuildMeta, meta_md5,
};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::scheduling::WaitDiagnostic;
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository};
use obsr_db::build::workers::PgWorkers;
use obsr_db::events::EventConsumer;
use obsr_db::pool::{Db, DbOptions};
use obsr_db::publish::{PgPublishedRepos, PublishInputs, PublishedRepoRepository};
use obsr_db::testing::{expire_build_job_lease, yocto_execution};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus, notify};
use obsr_db::yocto::projects::install_role;
use obsr_model::events::{
    AbortMode, Event, EventPayload, RepoAbortV1, RepoAbortV3, RepoAbortV4, RepoRebuildV1,
    RepoWipeV1,
};
use obsr_model::types::{PackageCode, RepoStateCode, Sha256, WaitReason};
use obsr_model::xml::result::{
    BuildRepoStatus, BuildStatus, RepositoryResult, ResultEntry, ResultList,
};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec, YoctoRole, YoctoSchemaVersion};
use serde_json::json;
use wiremock::matchers::body_json;

use super::*;

const SOURCE: &str = "0123456789abcdef0123456789abcdef";
const WIPE_PATH: &str = "/v1/repo/Factory/standard/x86_64/_wipe";

#[tokio::test]
async fn composition_controls_select_inherited_units_and_bind_abort_to_one_batch() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let pool = fixture.db.db().pool();
    let first: MultibuildName = "first:machine".parse()?;
    let second: MultibuildName = "second:machine".parse()?;
    let outside_job: MultibuildName = "other:machine".parse()?;
    let unknown: MultibuildName = "unknown:machine".parse()?;
    let digest: Sha256 = "a".repeat(64).parse()?;
    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    install_role(&mut tx, project.id, YoctoRole::Composition).await?;
    obsr_db::yocto::plans::request(&mut tx, &fixture.target).await?;
    let plan_id = sqlx::query_scalar::<_, i64>(
        "WITH context AS (
             INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
             VALUES ($1, $2, $3, '{}') RETURNING id
         ), task AS (
             INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                                      max_attempts, attempt, generation, settled_at, output)
             SELECT 'plan', id, $1, $2, 'succeeded', 2, 1, 1, 0, '{}' FROM context
             RETURNING id, context_id
         ), plan AS (
             INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                                      settled_at, task_id, blob_sha256)
             SELECT context_id, $1, $2, $4, 1, 0, id, $3 FROM task RETURNING id
         )
         UPDATE yocto_targets AS target SET current_plan_id = plan.id FROM plan
         WHERE target.repository_id = $1 AND target.arch = $2 RETURNING plan.id",
    )
    .bind(fixture.target.repository_id)
    .bind(fixture.prpa.arch().as_str())
    .bind(digest.as_str())
    .bind(leader.epoch.epoch)
    .fetch_one(&mut *tx)
    .await?;
    let task_spec = YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode: YoctoJobMode::Batch,
        mode_reason: None,
        execution: Some(yocto_execution()),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
        check_disabled_units: Vec::new(),
    };
    let batch = PgBuildJobs
        .create_yocto(
            &mut tx,
            &leader.epoch,
            NewYoctoBuildJob {
                target: &fixture.target,
                slot: 0,
                job_name: "yocto-batch",
                plan_digest: &digest,
                task_spec: &task_spec,
                dispatch_score: 0.0,
            },
        )
        .await?;
    sqlx::query(
        "WITH units AS (
             INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
             SELECT $1, unit, split_part(unit, ':', 1), 'layer', 'recipe.bb', '[]', $3
             FROM unnest($4::text[]) AS unit RETURNING plan_id, unit, signature
         )
         INSERT INTO yocto_job_units (job_id, plan_id, unit, expected_signature)
         SELECT $2, plan_id, unit, signature FROM units WHERE unit <> $5",
    )
    .bind(plan_id)
    .bind(batch.get())
    .bind(digest.as_str())
    .bind([first.as_str(), second.as_str(), outside_job.as_str()].as_slice())
    .bind(outside_job.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Scheduling,
            None,
            false,
            [
                (&first, PackageCode::Failed, None),
                (&second, PackageCode::Scheduled, None),
                (&outside_job, PackageCode::Failed, None),
            ],
        )
        .await?;

    let rebuild_outbox = consumer::<RepoRebuildV1>(&fixture).await?;
    let abort_outbox = consumer::<RepoAbortV3>(&fixture).await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![first.clone(), second.clone(), unknown.clone()];
    query.code = Some(PackageCode::Failed);
    let rebuild = fixture
        .backend
        .preview(BuildControlAction::Rebuild, &query)
        .await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&rebuild).await?),
        [vec![ItemOutcome::Accepted]],
    );
    let events = wait_for_events(&rebuild_outbox).await?;
    let [Event::RepoRebuildV1(event)] = events.as_slice() else {
        anyhow::bail!("expected one rebuild event, got {events:?}");
    };
    assert_eq!(event.package.as_ref(), Some(&first));
    assert_eq!(event.code, Some(PackageCode::Failed));
    assert_eq!(event.repository_id, Some(fixture.target.repository_id));
    fixture.backend.rebuild(&query).await?;
    assert_eq!(
        wait_for_events(&rebuild_outbox).await?,
        [Event::RepoRebuildV1(event.clone())],
    );

    query.packages = vec![outside_job.clone()];
    assert!(
        fixture
            .backend
            .preview(BuildControlAction::Abort, &query)
            .await?
            .targets()
            .is_empty(),
        "a current unit outside the active batch cannot cancel it"
    );
    query.packages = vec![second, first.clone(), first.clone(), unknown];
    query.code = None;
    let abort = fixture
        .backend
        .preview(BuildControlAction::Abort, &query)
        .await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&abort).await?),
        [vec![ItemOutcome::Accepted]],
    );
    let events = wait_for_events(&abort_outbox).await?;
    let [Event::RepoAbortV3(event)] = events.as_slice() else {
        anyhow::bail!("expected one bound abort event, got {events:?}");
    };
    assert_eq!(event.target, fixture.prpa);
    assert_eq!(event.repository_id, fixture.target.repository_id);
    assert_eq!(event.mode, AbortMode::Kill);
    assert_eq!(event.jobs.len(), 1);
    assert_eq!(event.jobs[0].job_id, batch);
    assert_eq!(event.jobs[0].package, first);
    fixture.backend.abort(&query).await?;
    assert_eq!(
        wait_for_events(&abort_outbox).await?,
        [Event::RepoAbortV3(event.clone())],
    );

    let mut tx = pool.begin().await?;
    let shared = dispatch_yocto_fixture_job(&mut tx, batch).await?;
    PgBuildJobs.mark_started(&mut tx, shared).await?;
    let sole = PgBuildJobs
        .create_yocto(
            &mut tx,
            &leader.epoch,
            NewYoctoBuildJob {
                target: &fixture.target,
                slot: 1,
                job_name: "yocto-sole",
                plan_digest: &digest,
                task_spec: &YoctoJobSpec {
                    mode: YoctoJobMode::Precise,
                    ..task_spec
                },
                dispatch_score: 0.0,
            },
        )
        .await?;
    sqlx::query(
        "INSERT INTO yocto_job_units (job_id, plan_id, unit, expected_signature)
         SELECT $1, plan_id, unit, signature FROM yocto_plan_units WHERE plan_id = $2 AND unit = $3",
    )
    .bind(sole.get())
    .bind(plan_id)
    .bind(outside_job.as_str())
    .execute(&mut *tx)
    .await?;
    let sole_lease = dispatch_yocto_fixture_job(&mut tx, sole).await?;
    tx.commit().await?;

    let before = abort_event_count(&fixture).await?;
    query.packages = vec![first];
    fixture.backend.abort_running(&query).await?;
    assert_eq!(abort_event_count(&fixture).await?, before, "shared job");
    query.packages = vec![outside_job.clone()];
    fixture.backend.abort_running(&query).await?;
    assert_eq!(
        abort_event_count(&fixture).await?,
        before,
        "dispatched sole job"
    );

    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, sole_lease).await?;
    tx.commit().await?;
    fixture.backend.abort_running(&query).await?;
    assert_eq!(
        wait_for_events(&abort_outbox).await?,
        [Event::RepoAbortV4(RepoAbortV4::new(
            fixture.prpa.clone(),
            fixture.target.repository_id,
            outside_job,
            sole,
            sole_lease.job.attempt,
        ))],
    );

    drop(leader);
    fixture.db.close().await;
    Ok(())
}

async fn dispatch_yocto_fixture_job(
    tx: &mut sqlx::PgTransaction<'_>,
    job: JobId,
) -> Result<JobLease> {
    // The ordinary dispatcher does not claim typed Yocto work.
    let (attempt, lease_id): (i32, i64) = sqlx::query_as(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = nextval('build_job_lease_seq'),
             lease_expires_at = clock_timestamp() + interval '1 minute',
             worker_id = 'worker', session_id = 'session', host_arch = arch,
             dispatched_at = clock_timestamp()
         WHERE id = $1 AND state = 'scheduled'
         RETURNING attempt, lease_id",
    )
    .bind(job.get())
    .fetch_one(&mut **tx)
    .await?;
    Ok(JobLease::from_wire(
        job.get().try_into()?,
        attempt.try_into()?,
        lease_id.try_into()?,
    )?)
}

#[tokio::test]
async fn confirmed_job_control_never_adopts_a_replacement_job() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let job_a = leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let lease = claim(&fixture).await?;
    let pool = fixture.db.db().pool();
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![fixture.package.clone(), fixture.package.clone()];
    let outbox = consumer::<RepoAbortV3>(&fixture).await?;
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events")
        .fetch_one(pool)
        .await?;
    let abort = fixture
        .backend
        .preview(BuildControlAction::Abort, &query)
        .await?;
    let restart = fixture
        .backend
        .preview(BuildControlAction::Restart, &query)
        .await?;
    let sysrq = fixture
        .backend
        .preview(BuildControlAction::Sysrq("w".parse()?), &query)
        .await?;
    query.packages.pop();
    assert_eq!(
        serde_json::to_vec(&abort)?,
        serde_json::to_vec(
            &fixture
                .backend
                .preview(BuildControlAction::Abort, &query)
                .await?
        )?,
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events")
            .fetch_one(pool)
            .await?,
        count,
    );
    assert!(
        shard
            .received_requests()
            .await
            .context("recorded requests")?
            .is_empty()
    );

    finish(&fixture, lease, &BuildOutcome::Failed).await?;
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
    tx.commit().await?;
    let job_b = leader.enqueue(&fixture, &fixture.package, false, 2).await?;
    assert_ne!(job_a, job_b);
    let b = claim(&fixture).await?;
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, b).await?;
    tx.commit().await?;

    let bus = PgWakeupBus::connect(fixture.db.db()).await?;
    let mut dispatch = bus.subscribe(&[Topic::Dispatch]).await?;
    for plan in [&abort, &restart, &sysrq] {
        assert_eq!(
            item_outcomes(fixture.backend.execute(plan).await?),
            [[ItemOutcome::Stale]]
        );
    }
    assert!(sysrq_hints(&fixture, &mut dispatch).await?.is_empty());
    let mut conn = pool.acquire().await?;
    let current = PgBuildJobs
        .locate(&mut conn, job_b)
        .await?
        .context("replacement job")?;
    assert_eq!(current.state, BuildJobState::Building);
    assert!(current.cancel_mode.is_none());
    drop(conn);

    let plan = fixture
        .backend
        .preview(BuildControlAction::Restart, &query)
        .await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&plan).await?),
        [[ItemOutcome::Accepted]]
    );
    let events = wait_for_events(&outbox).await?;
    let [Event::RepoAbortV3(event)] = events.as_slice() else {
        anyhow::bail!("only the newly confirmed job should be queued: {events:?}");
    };
    assert_eq!(event.jobs.len(), 1);
    assert_eq!(event.jobs[0].job_id, job_b);
    drop(dispatch);
    drop(bus);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_rebuild_does_not_widen_when_the_code_filter_changes() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let enters = "enters".parse()?;
    let leaves = "leaves".parse()?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (&enters, PackageCode::Succeeded, None),
                (&leaves, PackageCode::Failed, None),
                (&fixture.package, PackageCode::Failed, None),
            ],
        )
        .await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.code = Some(PackageCode::Failed);
    let plan = fixture
        .backend
        .preview(BuildControlAction::Rebuild, &query)
        .await?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (&enters, PackageCode::Failed, None),
                (&leaves, PackageCode::Succeeded, None),
                (&fixture.package, PackageCode::Failed, None),
            ],
        )
        .await?;
    assert_ne!(
        plan,
        fixture
            .backend
            .preview(BuildControlAction::Rebuild, &query)
            .await?
    );
    let outbox = consumer::<RepoRebuildV1>(&fixture).await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&plan).await?),
        [[ItemOutcome::Stale, ItemOutcome::Applied]],
    );
    let events = wait_for_events(&outbox).await?;
    let [Event::RepoRebuildV1(event)] = events.as_slice() else {
        anyhow::bail!("only the remaining approved package should be rebuilt: {events:?}");
    };
    assert_eq!(event.package.as_ref(), Some(&fixture.package));
    assert_eq!(event.repository_id, Some(fixture.target.repository_id));
    assert!(event.code.is_none());
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_rebuild_rejects_recreated_targets_but_continues_other_targets() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let pool = fixture.db.db().pool();
    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    let mut other = meta.children.repositories[0].clone();
    other.name = "unrelated".parse()?;
    meta.children.repositories.push(other.clone());
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;

    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![fixture.package.clone()];
    let plan = fixture
        .backend
        .preview(BuildControlAction::Rebuild, &query)
        .await?;
    let mut tx = pool.begin().await?;
    let without = ProjectMetaSpec {
        children: ProjectMetaChildren {
            repositories: vec![other],
            ..ProjectMetaChildren::default()
        },
        ..ProjectMetaSpec::default()
    };
    PgProjects
        .replace_meta(&mut tx, project.id, &without)
        .await?;
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    let replacement = resolve_target(&mut tx, &fixture.prpa)
        .await?
        .context("replacement repo")?;
    assert_ne!(replacement.repository_id, fixture.target.repository_id);
    tx.commit().await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&plan).await?),
        [[ItemOutcome::Stale], [ItemOutcome::Applied]],
    );

    let plan = fixture
        .backend
        .preview(BuildControlAction::Rebuild, &query)
        .await?;
    let mut tx = pool.begin().await?;
    PgProjects.soft_delete(&mut tx, project.id).await?;
    let replacement = PgProjects.create(&mut tx, fixture.prpa.project()).await?;
    PgProjects
        .replace_meta(&mut tx, replacement.id, &meta)
        .await?;
    tx.commit().await?;
    assert_eq!(
        fixture.backend.execute(&plan).await?,
        ControlExecution::Stale
    );
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_rebuild_rejects_a_new_result_and_oversized_preview() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let pool = fixture.db.db().pool();
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![fixture.package.clone()];
    let plan = fixture
        .backend
        .preview(BuildControlAction::Rebuild, &query)
        .await?;

    let job = fixture.commit_job().await;
    let text = format!("{SOURCE}  {PACKAGE}\n");
    let mut tx = pool.begin().await?;
    PgBuildMeta
        .put(
            &mut tx,
            &fixture.target,
            &fixture.package,
            &BuildMeta {
                srcmd5: SOURCE.parse()?,
                meta_md5: meta_md5(&text),
                is_fake: false,
                contents: BuildMetaContents::Inline(text),
                job_id: job.id,
                job_attempt: job.attempt,
                consecutive_failures: 0,
            },
        )
        .await?;
    tx.commit().await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&plan).await?),
        [[ItemOutcome::Stale]]
    );
    let mut conn = pool.acquire().await?;
    assert_eq!(
        PgBuildMeta
            .get(&mut conn, &fixture.target, &fixture.package)
            .await?
            .context("new result retained")?
            .metadata
            .job_id,
        job.id,
    );
    drop(conn);

    query.packages = (0..5001)
        .map(|i| format!("package-{i}").parse())
        .collect::<Result<_, _>>()?;
    assert_eq!(
        fixture
            .backend
            .preview(BuildControlAction::Rebuild, &query)
            .await
            .unwrap_err()
            .kind(),
        BackendErrorKind::PayloadTooLarge,
    );
    fixture.db.close().await;
    Ok(())
}

fn item_outcomes(execution: ControlExecution) -> Vec<Vec<ItemOutcome>> {
    match execution {
        ControlExecution::Completed(reports) => {
            reports.into_iter().map(|report| report.items).collect()
        }
        outcome => panic!("expected individual outcomes, got {outcome:?}"),
    }
}

#[tokio::test]
async fn confirmed_sysrq_does_not_retarget_a_new_attempt_of_the_same_job() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let id = leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let first = claim(&fixture).await?;
    let db = fixture.db.db();
    let mut tx = db.pool().begin().await?;
    PgBuildJobs.mark_started(&mut tx, first).await?;
    tx.commit().await?;
    let action = BuildControlAction::Sysrq(" ".parse()?);
    let query = BuildControlQuery::new(fixture.prpa.project().clone());
    let old = fixture.backend.preview(action, &query).await?;
    assert!(expire_build_job_lease(db.pool(), id).await?);
    let reaper = LeaderElector::new(db)
        .acquire(ReaperEpoch::ELECTION_NAME, "confirmed-sysrq")
        .await?
        .context("fixture reaper leadership")?;
    let epoch = ReaperEpoch {
        epoch: reaper.epoch(),
    };
    assert_eq!(
        PgBuildJobQueue::new(db).requeue_expired(&epoch, 1).await?,
        1
    );
    drop(reaper);
    let second = claim(&fixture).await?;
    assert_eq!(second.job.id, first.job.id);
    assert_ne!(second.job.attempt, first.job.attempt);
    let mut tx = db.pool().begin().await?;
    PgBuildJobs.mark_started(&mut tx, second).await?;
    tx.commit().await?;
    let bus = PgWakeupBus::connect(db).await?;
    let mut dispatch = bus.subscribe(&[Topic::Dispatch]).await?;

    assert_eq!(
        item_outcomes(fixture.backend.execute(&old).await?),
        [[ItemOutcome::Stale]]
    );
    assert!(sysrq_hints(&fixture, &mut dispatch).await?.is_empty());
    let new = fixture.backend.preview(action, &query).await?;
    assert_eq!(
        item_outcomes(fixture.backend.execute(&new).await?),
        [[ItemOutcome::Accepted]]
    );
    assert_eq!(
        sysrq_hints(&fixture, &mut dispatch).await?,
        [format!("sysrq:{}:{}: ", id.get(), second.job.attempt.get())],
    );
    drop(dispatch);
    drop(bus);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_wipe_fails_closed_on_an_old_shard() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let guarded = "/v1/repo/Factory/standard/x86_64/_wipe-guarded";
    Mock::given(method("POST"))
        .and(path(guarded))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("POST"))
        .and(path(WIPE_PATH))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&shard)
        .await;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![fixture.package.clone()];
    let plan = fixture
        .backend
        .preview(BuildControlAction::Wipe, &query)
        .await?;
    assert!(
        shard
            .received_requests()
            .await
            .context("recorded requests")?
            .is_empty()
    );
    assert_eq!(
        item_outcomes(fixture.backend.execute(&plan).await?),
        [[ItemOutcome::Failed(BackendErrorKind::Unavailable)]],
    );
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_wipe_reports_applied_items_when_notification_cannot_start() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let mut tx = fixture.db.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    let mut other = meta.children.repositories[0].clone();
    other.name = "unrelated".parse()?;
    meta.children.repositories.push(other);
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;

    let db = Db::connect(&DbOptions::new(fixture.db.url())).await?;
    let pool = db.pool().clone();
    let token = fixture._token.as_ref().context("fixture service token")?;
    let backend = Backend::connect(db, token.path())?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.packages = vec![fixture.package.clone()];
    let plan = backend.preview(BuildControlAction::Wipe, &query).await?;

    let shard_pool = pool.clone();
    Mock::given(method("POST"))
        .and(path("/v1/repo/Factory/standard/x86_64/_wipe-guarded"))
        .respond_with(move |_: &wiremock::Request| {
            // close marks the pool closed synchronously; draining it can wait until the test ends.
            drop(shard_pool.close());
            ResponseTemplate::new(200).set_body_json(json!({ "applied": [PACKAGE] }))
        })
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/repo/Factory/unrelated/x86_64/_wipe-guarded"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "applied": [PACKAGE] })))
        .expect(0)
        .mount(&shard)
        .await;

    let wipe_outbox = consumer::<RepoWipeV1>(&fixture).await?;
    assert_eq!(
        item_outcomes(backend.execute(&plan).await?),
        [
            [ItemOutcome::Failed(BackendErrorKind::Internal)],
            [ItemOutcome::Failed(BackendErrorKind::Internal)],
        ],
    );
    assert!(read_events(&wipe_outbox).await?.is_empty());
    pool.close().await;
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn rebuild_clears_only_matching_last_metadata_and_emits_a_scoped_request() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let retained = "retained".parse()?;
    let other_prpa: Prpa = "Factory/standard/aarch64".parse()?;
    let pool = fixture.db.db().pool();
    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    meta.children.repositories[0]
        .architectures
        .push(other_prpa.arch().clone());
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    let other = resolve_target(&mut tx, &other_prpa)
        .await?
        .context("additional architecture")?;
    tx.commit().await?;

    let leader = Lead::acquire(&fixture).await?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (&fixture.package, PackageCode::Succeeded, None),
                (&retained, PackageCode::Failed, None),
            ],
        )
        .await?;
    let job = leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let lease = claim(&fixture).await?;
    assert_eq!(lease.job.id, job);
    finish(&fixture, lease, &BuildOutcome::Succeeded).await?;

    let text = format!("{SOURCE}  {PACKAGE}\n");
    let meta = BuildMeta {
        srcmd5: SOURCE.parse()?,
        meta_md5: meta_md5(&text),
        is_fake: false,
        contents: BuildMetaContents::Inline(text),
        job_id: job,
        job_attempt: lease.job.attempt,
        consecutive_failures: 0,
    };
    let mut tx = pool.begin().await?;
    PgBuildMeta
        .put(&mut tx, &fixture.target, &fixture.package, &meta)
        .await?;
    PgSuccessMeta
        .put(
            &mut tx,
            &fixture.target,
            &fixture.package,
            &SuccessMeta {
                srcmd5: meta.srcmd5.clone(),
                meta_md5: meta.meta_md5.clone(),
                contents: meta.contents.clone(),
                job_id: meta.job_id,
                job_attempt: meta.job_attempt,
            },
        )
        .await?;
    PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
    PgBuildMeta
        .put(&mut tx, &fixture.target, &retained, &meta)
        .await?;
    PgBuildMeta
        .put(&mut tx, &other, &fixture.package, &meta)
        .await?;
    tx.commit().await?;

    let outbox = consumer::<RepoRebuildV1>(&fixture).await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.arch = Some(fixture.prpa.arch().clone());
    query.code = Some(PackageCode::Succeeded);
    query.packages = vec![
        retained.clone(),
        fixture.package.clone(),
        fixture.package.clone(),
    ];

    // If the outbox rejects a rebuild, the deleted metadata must not be committed.
    sqlx::query("ALTER TABLE events ADD CONSTRAINT reject_rebuild CHECK (kind <> 'repo.rebuild')")
        .execute(pool)
        .await?;
    assert_eq!(
        fixture.backend.rebuild(&query).await.unwrap_err().kind(),
        BackendErrorKind::Internal
    );
    assert!(
        PgBuildMeta
            .get(
                &mut *pool.acquire().await?,
                &fixture.target,
                &fixture.package
            )
            .await?
            .is_some(),
        "failed rebuild must preserve metadata"
    );
    sqlx::query("ALTER TABLE events DROP CONSTRAINT reject_rebuild")
        .execute(pool)
        .await?;

    // A concurrent import updating the selected metadata row must not turn the
    // rebuild into a serialization failure.
    let mut import = pool.begin().await?;
    let import_pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(&mut *import)
        .await?;
    PgBuildMeta
        .put(&mut import, &fixture.target, &fixture.package, &meta)
        .await?;
    let mut rebuild = pin!(fixture.backend.rebuild(&query));
    let wait_for_delete = async {
        loop {
            let blocked = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                    SELECT FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))
                )",
            )
            .bind(import_pid)
            .fetch_one(pool)
            .await?;
            if blocked {
                return Ok::<_, sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let timeout = Duration::from_secs(5);
    tokio::select! {
        result = &mut rebuild => panic!("rebuild returned while the importer held the row: {result:?}"),
        waited = tokio::time::timeout(timeout, wait_for_delete) => waited??,
    }
    import.commit().await?;
    tokio::time::timeout(timeout, rebuild).await??;

    let mut conn = pool.acquire().await?;
    assert!(
        PgBuildMeta
            .get(&mut conn, &fixture.target, &fixture.package)
            .await?
            .is_none()
    );
    assert!(
        PgBuildMeta
            .get(&mut conn, &fixture.target, &retained)
            .await?
            .is_some()
    );
    assert!(
        PgBuildMeta
            .get(&mut conn, &other, &fixture.package)
            .await?
            .is_some()
    );
    assert!(
        PgSuccessMeta
            .get_many(
                &mut conn,
                &fixture.target,
                std::slice::from_ref(&fixture.package)
            )
            .await?
            .contains_key(&fixture.package)
    );
    drop(conn);
    let events = wait_for_events(&outbox).await?;
    let [Event::RepoRebuildV1(event)] = events.as_slice() else {
        panic!("expected one rebuild request, got {events:?}");
    };
    assert_eq!(event.project, query.project);
    assert_eq!(event.repository.as_ref(), Some(fixture.prpa.repository()));
    assert_eq!(event.arch, query.arch);
    assert_eq!(event.package.as_ref(), Some(&fixture.package));
    assert_eq!(event.code, query.code);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn rebuild_lastbuild_uses_history_then_packstatus_without_refiltering() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let fallback = "fallback".parse()?;
    let recovered = "recovered".parse()?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (&fixture.package, PackageCode::Succeeded, None),
                (&fallback, PackageCode::Failed, None),
                (&recovered, PackageCode::Failed, None),
            ],
        )
        .await?;
    let pool = fixture.db.db().pool();
    for (package, outcome) in [
        (&fixture.package, BuildOutcome::Failed),
        (&recovered, BuildOutcome::Succeeded),
    ] {
        leader.enqueue(&fixture, package, false, 1).await?;
        let lease = claim(&fixture).await?;
        finish(&fixture, lease, &outcome).await?;
        let mut tx = pool.begin().await?;
        PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
        tx.commit().await?;
    }

    let outbox = consumer::<RepoRebuildV1>(&fixture).await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.lastbuild = true;
    query.code = Some(PackageCode::Failed);
    fixture.backend.rebuild(&query).await?;
    let events = wait_for_events(&outbox).await?;
    let [Event::RepoRebuildV1(first), Event::RepoRebuildV1(second)] = events.as_slice() else {
        panic!("expected two selected packages, got {events:?}");
    };
    let mut packages = [first.package.as_ref(), second.package.as_ref()];
    packages.sort_unstable();
    assert_eq!(packages, [Some(&fallback), Some(&fixture.package)]);
    assert_eq!(first.code, None);
    assert_eq!(second.code, None);

    query.code = None;
    query.packages = vec![recovered];
    fixture.backend.rebuild(&query).await?;
    let events = wait_for_events(&outbox).await?;
    let [Event::RepoRebuildV1(event)] = events.as_slice() else {
        panic!("expected one explicit package without a code filter, got {events:?}");
    };
    assert_eq!(event.package.as_ref(), query.packages.first());
    assert_eq!(event.code, None);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn wipe_announces_success_and_cancellation_commands_only_enqueue_events() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let job = leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let lease = claim(&fixture).await?;
    let pool = fixture.db.db().pool();
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;

    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.repository = Some(fixture.prpa.repository().clone());
    query.arch = Some(fixture.prpa.arch().clone());
    query.packages = vec![fixture.package.clone(), fixture.package.clone()];
    let wipe_outbox = consumer::<RepoWipeV1>(&fixture).await?;
    let matcher = || {
        Mock::given(method("POST"))
            .and(path(WIPE_PATH))
            .and(header("authorization", "Bearer facade-test-token"))
            .and(body_json(json!({ "packages": [PACKAGE] })))
    };
    let failed = matcher()
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    assert_eq!(
        fixture.backend.wipe(&query).await.unwrap_err().kind(),
        BackendErrorKind::Unavailable
    );
    // A single read only proves that no wipe event is visible yet.
    assert!(
        read_events(&wipe_outbox).await?.is_empty(),
        "failed wipes must not be announced"
    );
    drop(failed);

    matcher()
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "generation": 13 })))
        .expect(1)
        .mount(&shard)
        .await;
    fixture.backend.wipe(&query).await?;
    let events = wait_for_events(&wipe_outbox).await?;
    let [Event::RepoWipeV1(event)] = events.as_slice() else {
        panic!("expected one successful wipe, got {events:?}");
    };
    assert_eq!(event.project, query.project);
    assert_eq!(event.repository, query.repository);
    assert_eq!(event.arch, query.arch);
    assert_eq!(event.package.as_ref(), Some(&fixture.package));

    let abort_outbox = consumer::<RepoAbortV1>(&fixture).await?;
    fixture.backend.abort(&query).await?;
    let events = wait_for_events(&abort_outbox).await?;
    let [Event::RepoAbortV1(event)] = events.as_slice() else {
        panic!("expected one abort request, got {events:?}");
    };
    assert_eq!(event.project, query.project);
    assert_eq!(event.repository, query.repository);
    assert_eq!(event.arch, query.arch);
    assert_eq!(event.package.as_ref(), Some(&fixture.package));

    fixture.backend.restart(&query).await?;
    let events = wait_for_events(&abort_outbox).await?;
    let [Event::RepoAbortV2(event)] = events.as_slice() else {
        panic!("expected one restart request, got {events:?}");
    };
    assert_eq!(event.mode, AbortMode::Restart);
    assert_eq!(event.project, query.project);
    assert_eq!(event.repository, query.repository);
    assert_eq!(event.arch, query.arch);
    assert_eq!(event.package.as_ref(), Some(&fixture.package));

    let location = PgBuildJobs
        .locate(&mut *pool.acquire().await?, job)
        .await?
        .context("job remains live for scheduler cancellation")?;
    assert_eq!(location.state, BuildJobState::Building);
    assert_eq!(
        location.cancel_mode, None,
        "facade does not write scheduler-owned state"
    );
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn abort_running_binds_exact_flavors_and_targets_to_building_attempts() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let pool = fixture.db.db().pool();
    let outbox = consumer::<RepoAbortV4>(&fixture).await?;
    let other_repo = "Factory/other/x86_64".parse::<Prpa>()?;
    let other_arch = "Factory/standard/aarch64".parse::<Prpa>()?;
    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    let mut repo = meta.children.repositories[0].clone();
    repo.name = other_repo.repository().clone();
    meta.children.repositories.push(repo);
    meta.children.repositories[0]
        .architectures
        .push(other_arch.arch().clone());
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    let repo_target = resolve_target(&mut tx, &other_repo)
        .await?
        .context("second repository target")?;
    let arch_target = resolve_target(&mut tx, &other_arch)
        .await?
        .context("second architecture target")?;
    tx.commit().await?;

    let leader = Lead::acquire(&fixture).await?;
    let arch_leader = Lead::acquire_target(&fixture, &arch_target).await?;
    let base = "sample".parse()?;
    let sibling = "sample:other".parse()?;
    let finished = "finished".parse()?;
    let dispatched = "dispatched".parse()?;
    let scheduled = "scheduled".parse()?;
    let missing = "missing".parse()?;
    leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let first = claim(&fixture).await?;
    let mut tx = pool.begin().await?;
    PgBuildJobs.release(&mut tx, first).await?;
    tx.commit().await?;
    let current = claim(&fixture).await?;
    assert_eq!(current.job.id, first.job.id);
    assert_ne!(current.job.attempt, first.job.attempt);

    let mut running = Vec::new();
    for package in [&base, &sibling] {
        leader.enqueue(&fixture, package, false, 1).await?;
        running.push(claim(&fixture).await?);
    }
    leader
        .enqueue_target(&fixture, &repo_target, &fixture.package, false, 1)
        .await?;
    let repo_lease = claim(&fixture).await?;
    arch_leader
        .enqueue_target(&fixture, &arch_target, &fixture.package, false, 1)
        .await?;
    let arch_lease = claim_target(&fixture, &arch_target).await?;
    running.extend([current, repo_lease, arch_lease]);
    let mut tx = pool.begin().await?;
    for lease in running {
        PgBuildJobs.mark_started(&mut tx, lease).await?;
    }
    tx.commit().await?;

    leader.enqueue(&fixture, &finished, false, 1).await?;
    finish(&fixture, claim(&fixture).await?, &BuildOutcome::Succeeded).await?;
    leader.enqueue(&fixture, &dispatched, false, 1).await?;
    claim(&fixture).await?;
    leader.enqueue(&fixture, &scheduled, false, 1).await?;

    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    for package in [finished, dispatched, scheduled, missing] {
        query.packages = vec![package];
        fixture.backend.abort_running(&query).await?;
    }
    for (packages, code, lastbuild) in [
        (vec![], None, false),
        (vec![fixture.package.clone(), sibling], None, false),
        (vec![fixture.package.clone(); 2], None, false),
        (
            vec![fixture.package.clone()],
            Some(PackageCode::Building),
            false,
        ),
        (vec![fixture.package.clone()], None, true),
    ] {
        query.packages = packages;
        query.code = code;
        query.lastbuild = lastbuild;
        assert_eq!(
            fixture
                .backend
                .abort_running(&query)
                .await
                .unwrap_err()
                .kind(),
            BackendErrorKind::InvalidInput,
        );
    }
    assert_eq!(abort_event_count(&fixture).await?, 0);

    let expected = |prpa: &Prpa, target: &Target, lease: JobLease| {
        Event::RepoAbortV4(RepoAbortV4::new(
            prpa.clone(),
            target.repository_id,
            fixture.package.clone(),
            lease.job.id,
            lease.job.attempt,
        ))
    };
    let primary = expected(&fixture.prpa, &fixture.target, current);
    let repository = expected(&other_repo, &repo_target, repo_lease);
    let architecture = expected(&other_arch, &arch_target, arch_lease);
    query.packages = vec![fixture.package.clone()];
    query.lastbuild = false;
    fixture.backend.abort_running(&query).await?;
    let events = wait_for_events(&outbox).await?;
    assert_eq!(events.len(), 3);
    for event in [&primary, &repository, &architecture] {
        assert!(events.contains(event), "missing {event:?} in {events:?}");
    }

    query.repository = Some(other_repo.repository().clone());
    fixture.backend.abort_running(&query).await?;
    assert_eq!(wait_for_events(&outbox).await?, [repository]);
    query.repository = None;
    query.arch = Some(other_arch.arch().clone());
    fixture.backend.abort_running(&query).await?;
    assert_eq!(wait_for_events(&outbox).await?, [architecture]);

    drop(arch_leader);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn sysrq_notifies_only_selected_building_attempts() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let pool = fixture.db.db().pool();
    let bus = PgWakeupBus::connect(fixture.db.db()).await?;
    let mut dispatch = bus.subscribe(&[Topic::Dispatch]).await?;
    let mut query = BuildControlQuery::new(fixture.prpa.project().clone());
    query.repository = Some(fixture.prpa.repository().clone());
    query.arch = Some(fixture.prpa.arch().clone());
    let key = " ".parse()?;

    fixture.backend.sysrq(&query, key).await?;
    assert!(sysrq_hints(&fixture, &mut dispatch).await?.is_empty());

    let leader = Lead::acquire(&fixture).await?;
    let other = "other".parse()?;
    leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let selected = claim(&fixture).await?;
    leader.enqueue(&fixture, &other, false, 1).await?;
    let unselected = claim(&fixture).await?;
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, selected).await?;
    PgBuildJobs.mark_started(&mut tx, unselected).await?;
    tx.commit().await?;
    leader
        .enqueue(&fixture, &"dispatched".parse()?, false, 1)
        .await?;
    claim(&fixture).await?;
    leader
        .enqueue(&fixture, &"scheduled".parse()?, false, 1)
        .await?;

    let hint =
        |lease: JobLease| format!("sysrq:{}:{}: ", lease.job.id.get(), lease.job.attempt.get());
    fixture.backend.sysrq(&query, key).await?;
    let mut expected = [hint(selected), hint(unselected)];
    expected.sort_unstable();
    assert_eq!(sysrq_hints(&fixture, &mut dispatch).await?, expected);

    query.packages = vec![fixture.package.clone()];
    fixture.backend.sysrq(&query, key).await?;
    assert_eq!(
        sysrq_hints(&fixture, &mut dispatch).await?,
        [hint(selected)]
    );
    drop(dispatch);
    drop(bus);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

async fn sysrq_hints(fixture: &Fixture, dispatch: &mut impl Subscription) -> Result<Vec<String>> {
    // A notification committed after the facade call marks the end of its hints.
    const BARRIER: &str = "facade-sysrq-barrier";
    let mut conn = fixture.db.db().pool().acquire().await?;
    notify(&mut conn, Topic::Dispatch, BARRIER).await?;
    timeout(Duration::from_secs(5), async {
        let mut hints = Vec::new();
        while let Some(wakeup) = dispatch.recv().await {
            match wakeup {
                Wakeup::Hint { hint, .. } if hint == BARRIER => {
                    hints.sort_unstable();
                    return Ok(hints);
                }
                Wakeup::Hint { hint, .. } if hint.starts_with("sysrq:") => hints.push(hint),
                Wakeup::Hint { .. } => {}
                Wakeup::Resync => anyhow::bail!("dispatch listener missed notifications"),
            }
        }
        anyhow::bail!("dispatch listener closed before the barrier");
    })
    .await?
}

#[tokio::test]
async fn status_reports_badhost_countdown_without_identifying_workers() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Building,
            None,
            false,
            [(&fixture.package, PackageCode::Scheduled, None)],
        )
        .await?;
    let id = leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let db = fixture.db.db();
    let pool = db.pool();
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots,
                              badhost_generation)
         VALUES ('early-host', 'worker', 'pool', $1, ARRAY[$1::text], 'kvm', '{}', 'test', 2, 4, 3),
                ('later-host', 'worker', 'pool', $1, ARRAY[$1::text], 'kvm', '{}', 'test', 2, 4, 0)",
    )
    .bind(fixture.target.arch.as_str())
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE build_jobs SET badhosts = jsonb_build_object(
             'early-host', statement_timestamp() + interval '123.25 seconds',
             'later-host', statement_timestamp() + interval '4 minutes'
         ), badhost_generations = '{\"early-host\":3,\"later-host\":0}' WHERE id = $1",
    )
    .bind(id.get())
    .execute(pool)
    .await?;

    let reaper = LeaderElector::new(db)
        .acquire(ReaperEpoch::ELECTION_NAME, "build-facade-badhost")
        .await?
        .context("fixture reaper leadership")?;
    let fence = ReaperEpoch {
        epoch: reaper.epoch(),
    };
    let queue = PgBuildJobQueue::new(db);
    let query = ResultQuery::new(fixture.prpa.project().clone());
    for invalidate in [
        "UPDATE build_jobs SET badhost_wait_checked_at = statement_timestamp() - interval '31 seconds' WHERE id = $1",
        "UPDATE build_jobs SET badhosts = jsonb_set(badhosts, '{early-host}', to_jsonb(statement_timestamp())) WHERE id = $1",
    ] {
        queue
            .refresh_wait_reasons(&fence, None, 1, |job| {
                assert_eq!(job.id, id);
                assert_eq!(
                    job.active_badhosts,
                    [("early-host".into(), 3), ("later-host".into(), 0)].into()
                );
                Some(WaitDiagnostic::Badhost(job.active_badhosts.clone()))
            })
            .await?;

        let result = status(&fixture, &query).await?;
        let (code, details) = package_status(&result, PACKAGE)?;
        assert_eq!(code, PackageCode::Scheduled);
        let [detail] = details else {
            anyhow::bail!("expected one bad-host detail, got {details:?}");
        };
        let remaining: u32 = detail
            .strip_prefix("badhost: all eligible workers cooling down; retry in ")
            .and_then(|value| value.strip_suffix('s'))
            .context("bad-host countdown text")?
            .parse()?;
        assert!((1..=124).contains(&remaining), "{detail}");
        let xml = result_xml(result)?;
        assert!(xml.contains(r#"code="scheduled""#), "{xml}");
        assert!(
            !xml.contains("early-host") && !xml.contains("later-host"),
            "{xml}"
        );

        sqlx::query(invalidate).bind(id.get()).execute(pool).await?;
        assert_eq!(
            package_status(&status(&fixture, &query).await?, PACKAGE)?,
            (PackageCode::Scheduled, &[][..])
        );
    }

    // Simulate refreshing after the early worker leaves the candidate set.
    queue
        .refresh_wait_reasons(&fence, None, 1, |job| {
            assert_eq!(job.active_badhosts, [("later-host".into(), 0)].into());
            Some(WaitDiagnostic::Badhost(job.active_badhosts.clone()))
        })
        .await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(package_status(&result, PACKAGE)?.1.len(), 1);
    let mut tx = pool.begin().await?;
    assert_eq!(
        PgWorkers.clear_badhost(&mut tx, "later-host").await?,
        Some(1)
    );
    tx.commit().await?;
    assert_eq!(
        package_status(&status(&fixture, &query).await?, PACKAGE)?,
        (PackageCode::Scheduled, &[][..])
    );
    Ok(())
}

#[tokio::test]
async fn status_combines_live_jobs_publication_and_latest_history() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let sign: MultibuildName = "signed".parse()?;
    let disabled: MultibuildName = "disabled".parse()?;
    let absent = "not-in-snapshot".parse()?;
    let mut query = ResultQuery::new(fixture.prpa.project().clone());
    query.packages = vec![
        fixture.package.clone(),
        disabled.clone(),
        sign.clone(),
        absent,
    ];
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            true,
            [
                (&fixture.package, PackageCode::Scheduled, None),
                (&sign, PackageCode::Scheduled, None),
                (&disabled, PackageCode::Disabled, Some("build is disabled")),
            ],
        )
        .await?;
    let pool = fixture.db.db().pool();
    let repo = fixture.target.repository_id;
    let mut tx = pool.begin().await?;
    let generation = PgPublishedRepos.begin(&mut tx, repo).await?;
    tx.commit().await?;

    leader.enqueue(&fixture, &fixture.package, false, 1).await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::Publishing));
    assert_eq!(result.state, result.code);
    assert_eq!(result.dirty, Some(true));
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Scheduled, &[][..])
    );
    assert_eq!(
        package_status(&result, "disabled")?,
        (PackageCode::Disabled, &["build is disabled".to_owned()][..])
    );
    assert_eq!(
        package_status(&result, "not-in-snapshot")?,
        (PackageCode::Unknown, &[][..])
    );
    let xml = result_xml(result)?;
    assert!(xml.contains(r#" dirty="true""#), "{xml}");

    let reaper = LeaderElector::new(fixture.db.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "build-facade-test")
        .await?
        .context("fixture reaper leadership")?;
    let fence = ReaperEpoch {
        epoch: reaper.epoch(),
    };
    let queue = PgBuildJobQueue::new(fixture.db.db());
    for (reason, detail) in [
        (
            WaitReason::Isolation,
            "no worker meets the isolation policy",
        ),
        (
            WaitReason::Capacity,
            "no worker has enough capacity for this build",
        ),
    ] {
        queue
            .refresh_wait_reasons(&fence, None, 1, |_| Some(reason.into()))
            .await?;
        let result = status(&fixture, &query).await?;
        assert_eq!(
            package_status(&result, PACKAGE)?,
            (PackageCode::Scheduled, &[detail.to_owned()][..])
        );
    }
    drop(reaper);

    let lease = claim(&fixture).await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Dispatching, &[][..])
    );
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            repo,
            generation,
            "snapshot",
            &PublishInputs::from([(fixture.prpa.arch().clone(), 0)]),
            true,
        )
        .await?;
    tx.commit().await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::Published));
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (
            PackageCode::Building,
            &["building on worker".to_owned()][..]
        )
    );

    finish(&fixture, lease, &BuildOutcome::Succeeded).await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Finished, &["succeeded".to_owned()][..])
    );
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
    let generation = PgPublishedRepos.begin(&mut tx, repo).await?;
    let generation = PgPublishedRepos
        .mark_failed(&mut tx, repo, generation, "publisher failed")
        .await?;
    tx.commit().await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::PublishFailed));
    assert_eq!(result.details.as_deref(), Some("publisher failed"));
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Finished, &["succeeded".to_owned()][..])
    );

    leader.enqueue(&fixture, &fixture.package, false, 2).await?;
    let failed = claim(&fixture).await?;
    finish(&fixture, failed, &BuildOutcome::Failed).await?;
    let mut tx = pool.begin().await?;
    PgBuildJobs.mark_imported(&mut tx, failed.job).await?;
    tx.commit().await?;
    leader.enqueue(&fixture, &sign, true, 1).await?;
    finish(&fixture, claim(&fixture).await?, &BuildOutcome::Succeeded).await?;
    query.codes = vec![PackageCode::Signing];
    let result = status(&fixture, &query).await?;
    assert_eq!(package_status(&result, "signed")?.0, PackageCode::Signing);
    assert!(
        package_status(&result, PACKAGE).is_err(),
        "filter applies after overlay"
    );

    query.codes.clear();
    query.lastbuild = true;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Failed, &[][..])
    );
    assert_eq!(package_status(&result, "signed")?.0, PackageCode::Unknown);

    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            Some("scheduler diagnostic"),
            false,
            [(&sign, PackageCode::Scheduled, None)],
        )
        .await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::Finished));
    assert_eq!(result.details.as_deref(), Some("scheduler diagnostic"));

    let mut tx = pool.begin().await?;
    PgPublishedRepos
        .unpublish(&mut tx, repo, generation)
        .await?;
    tx.commit().await?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [(&sign, PackageCode::Scheduled, None)],
        )
        .await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::Unpublished));

    leader
        .snapshot(
            &fixture,
            RepoStateCode::Building,
            None,
            false,
            [(&sign, PackageCode::Scheduled, None)],
        )
        .await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(result.code, Some(RepoStateCode::Building));
    assert_eq!(result.dirty, None);
    let xml = result_xml(result)?;
    assert!(!xml.contains(" dirty="), "{xml}");
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_status_reports_scheduler_state_without_publication_overlay() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    assert_eq!(
        fixture.backend.repository_status(&fixture.prpa).await?,
        BuildRepoStatus {
            code: RepoStateCode::Unknown,
            dirty: None,
            details: None,
            build_id: None,
        },
        "a configured target without a snapshot reports unknown"
    );

    let missing: Prpa = "Factory/standard/aarch64".parse()?;
    let error = fixture
        .backend
        .repository_status(&missing)
        .await
        .expect_err("an unconfigured architecture has no repository status");
    assert_eq!(error.kind(), BackendErrorKind::NotFound);

    let leader = Lead::acquire(&fixture).await?;
    let mut tx = fixture.db.db().pool().begin().await?;
    PgPublishedRepos
        .begin(&mut tx, fixture.target.repository_id)
        .await?;
    tx.commit().await?;
    for (code, dirty, details, expected_dirty) in [
        (
            RepoStateCode::Finished,
            true,
            Some("scheduler diagnostic"),
            Some(true),
        ),
        (RepoStateCode::Scheduling, false, None, Some(true)),
        (RepoStateCode::Finished, false, None, None),
    ] {
        leader
            .snapshot(&fixture, code.clone(), details, dirty, [])
            .await?;
        assert_eq!(
            fixture.backend.repository_status(&fixture.prpa).await?,
            BuildRepoStatus {
                code,
                dirty: expected_dirty,
                details: details.map(str::to_owned),
                build_id: None,
            },
            "scheduler snapshot has dirty={dirty}"
        );
    }
    let query = ResultQuery::new(fixture.prpa.project().clone());
    assert_eq!(
        status(&fixture, &query).await?.code,
        Some(RepoStateCode::Publishing),
        "the aggregate result applies the publication overlay to the same snapshot"
    );
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn status_versrel_is_opt_in_and_reports_only_surviving_successes() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let failed: MultibuildName = "failed".parse()?;
    let retained: MultibuildName = "retained".parse()?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (&fixture.package, PackageCode::Failed, None),
                (&failed, PackageCode::Failed, None),
                (&retained, PackageCode::Succeeded, None),
            ],
        )
        .await?;
    let pool = fixture.db.db().pool();
    for (package, bcnt, outcome) in [
        (&fixture.package, 1, BuildOutcome::Succeeded),
        (&fixture.package, 2, BuildOutcome::Failed),
        (&failed, 1, BuildOutcome::Failed),
        (&retained, 3, BuildOutcome::Succeeded),
    ] {
        leader.enqueue(&fixture, package, false, bcnt).await?;
        let lease = claim(&fixture).await?;
        finish(&fixture, lease, &outcome).await?;
        let mut tx = pool.begin().await?;
        if outcome == BuildOutcome::Succeeded {
            let text = format!("{SOURCE}  {package}\n");
            PgSuccessMeta
                .put(
                    &mut tx,
                    &fixture.target,
                    package,
                    &SuccessMeta {
                        srcmd5: SOURCE.parse()?,
                        meta_md5: meta_md5(&text),
                        contents: BuildMetaContents::Inline(text),
                        job_id: lease.job.id,
                        job_attempt: lease.job.attempt,
                    },
                )
                .await?;
        }
        PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
        tx.commit().await?;
    }

    let mut query = ResultQuery::new(fixture.prpa.project().clone());
    let result = status(&fixture, &query).await?;
    for name in [PACKAGE, failed.as_str(), retained.as_str()] {
        assert_eq!(
            package_entry(&result, name)?.versrel,
            None,
            "version and release must be opt-in for {name}"
        );
    }

    query.versrel = true;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_entry(&result, PACKAGE)?.versrel.as_deref(),
        Some("1-1"),
        "a newer failed build must not replace the successful version"
    );
    assert_eq!(
        package_entry(&result, failed.as_str())?.versrel,
        None,
        "a failed-only package has no successful version"
    );
    assert_eq!(
        package_entry(&result, retained.as_str())?
            .versrel
            .as_deref(),
        Some("1-3")
    );

    // Wipe removes successful metadata without deleting build history.
    let mut tx = pool.begin().await?;
    PgSuccessMeta
        .delete_many(
            &mut tx,
            &fixture.target,
            std::slice::from_ref(&fixture.package),
        )
        .await?;
    tx.commit().await?;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_entry(&result, PACKAGE)?.versrel,
        None,
        "wipe must hide the version from surviving history"
    );
    assert_eq!(
        package_entry(&result, retained.as_str())?
            .versrel
            .as_deref(),
        Some("1-3"),
        "wipe must not hide another package's version"
    );
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn published_requires_all_finished_architectures_even_with_an_arch_filter() -> Result<()> {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let pool = fixture.db.db().pool();
    let repo = fixture.target.repository_id;
    let arch = fixture.prpa.arch();
    let other: Prpa = "Factory/standard/aarch64".parse()?;
    let other_arch = other.arch();
    let mut tx = pool.begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, fixture.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    meta.children.repositories[0]
        .architectures
        .push(other_arch.clone());
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    let sibling = resolve_target(&mut tx, &other).await?.context("sibling")?;
    let generation = PgPublishedRepos.begin(&mut tx, repo).await?;
    PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            repo,
            generation,
            "first",
            &PublishInputs::from([(arch.clone(), 0)]),
            false,
        )
        .await?;
    tx.commit().await?;
    let leader = Lead::acquire(&fixture).await?;
    leader
        .snapshot(&fixture, RepoStateCode::Finished, None, false, [])
        .await?;
    let mut query = ResultQuery::new(fixture.prpa.project().clone());
    query.arch = Some(arch.clone());
    assert_eq!(
        status(&fixture, &query).await?.code,
        Some(RepoStateCode::Published)
    );

    let other_leader = LeaderElector::new(fixture.db.db())
        .acquire(&SchedulerEpoch::election_name(other_arch), "sibling")
        .await?
        .context("sibling leadership")?;
    let mut tx = pool.begin().await?;
    PgPrpaState
        .store_if_changed(
            &mut tx,
            &SchedulerEpoch {
                arch: other_arch.clone(),
                epoch: other_leader.epoch(),
            },
            &sibling,
            &PrpaStateUpdate {
                state: RepoStateCode::Finished,
                details: None,
                dirty: false,
                packstatus: PackStatusSnapshot {
                    format: 1,
                    packages: Default::default(),
                },
                lastcheck: None,
            },
        )
        .await?;
    tx.commit().await?;
    // Missing input is not equivalent to a snapshot of generation zero.
    assert_eq!(
        status(&fixture, &query).await?.code,
        Some(RepoStateCode::Finished)
    );
    let mut tx = pool.begin().await?;
    let generation = PgPublishedRepos.begin(&mut tx, repo).await?;
    PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            repo,
            generation,
            "both",
            &PublishInputs::from([(arch.clone(), 0), (other_arch.clone(), 0)]),
            false,
        )
        .await?;
    tx.commit().await?;
    assert_eq!(
        status(&fixture, &query).await?.code,
        Some(RepoStateCode::Published)
    );
    let mut tx = pool.begin().await?;
    PgBinaries
        .set_full_entries(&mut tx, &sibling, &[], 0)
        .await?;
    tx.commit().await?;
    assert_eq!(
        status(&fixture, &query).await?.code,
        Some(RepoStateCode::Finished)
    );
    query.arch = None;
    let all = fixture.backend.status(&query).await?;
    assert_eq!(all.results.len(), 2);
    assert!(
        all.results
            .iter()
            .all(|r| r.code == Some(RepoStateCode::Finished) && r.state == r.code)
    );
    drop(other_leader);
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn lastbuild_reports_only_log_outcomes_and_filters_the_effective_code() -> Result<()> {
    use BuildOutcome::{Failed, GenBuildReqs, Succeeded, Unchanged};

    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let leader = Lead::acquire(&fixture).await?;
    let unchanged = "unchanged".parse()?;
    let failed = "failed".parse()?;
    let gen_only = "gen-only".parse()?;
    let unbuilt = "unbuilt".parse()?;
    leader
        .snapshot(
            &fixture,
            RepoStateCode::Finished,
            None,
            false,
            [
                (
                    &fixture.package,
                    PackageCode::Scheduled,
                    Some("not a last-build detail"),
                ),
                (&unchanged, PackageCode::Scheduled, None),
                (&failed, PackageCode::Scheduled, None),
                (&gen_only, PackageCode::Scheduled, None),
                (&unbuilt, PackageCode::Scheduled, None),
            ],
        )
        .await?;
    let histories: [(_, &[_]); 4] = [
        (&fixture.package, &[Failed, Unchanged, GenBuildReqs]),
        (&unchanged, &[Succeeded, Unchanged]),
        (&failed, &[Succeeded, Failed, GenBuildReqs]),
        (&gen_only, &[GenBuildReqs]),
    ];
    let pool = fixture.db.db().pool();
    for (package, outcomes) in histories {
        for (index, outcome) in outcomes.iter().enumerate() {
            leader
                .enqueue(&fixture, package, false, i32::try_from(index + 1)?)
                .await?;
            let lease = claim(&fixture).await?;
            finish(&fixture, lease, outcome).await?;
            let mut tx = pool.begin().await?;
            PgBuildJobs.mark_imported(&mut tx, lease.job).await?;
            tx.commit().await?;
        }
    }

    let mut query = ResultQuery::new(fixture.prpa.project().clone());
    query.lastbuild = true;
    let result = status(&fixture, &query).await?;
    assert_eq!(
        package_status(&result, PACKAGE)?,
        (PackageCode::Succeeded, &[][..])
    );
    assert_eq!(
        package_status(&result, "unchanged")?.0,
        PackageCode::Succeeded
    );
    assert_eq!(package_status(&result, "failed")?.0, PackageCode::Failed);
    assert_eq!(package_status(&result, "gen-only")?.0, PackageCode::Unknown);
    assert_eq!(package_status(&result, "unbuilt")?.0, PackageCode::Unknown);

    query.codes = vec![PackageCode::Succeeded];
    let result = status(&fixture, &query).await?;
    assert_eq!(result.entries.len(), 2);
    assert_eq!(package_status(&result, PACKAGE)?.0, PackageCode::Succeeded);
    assert_eq!(
        package_status(&result, "unchanged")?.0,
        PackageCode::Succeeded
    );
    let xml = result_xml(result)?;
    assert!(
        xml.contains(r#"<status package="sample:flavor" code="succeeded""#),
        "{xml}"
    );

    query.codes = vec![PackageCode::Failed];
    let result = status(&fixture, &query).await?;
    assert_eq!(result.entries.len(), 1);
    assert_eq!(package_status(&result, "failed")?.0, PackageCode::Failed);

    query.codes = vec![PackageCode::Unknown];
    let result = status(&fixture, &query).await?;
    assert_eq!(result.entries.len(), 2);
    assert_eq!(package_status(&result, "gen-only")?.0, PackageCode::Unknown);
    assert_eq!(package_status(&result, "unbuilt")?.0, PackageCode::Unknown);

    query.codes = vec![
        PackageCode::from("genbuildreqs"),
        PackageCode::from("unchanged"),
    ];
    assert!(status(&fixture, &query).await?.entries.is_empty());
    drop(leader);
    fixture.db.close().await;
    Ok(())
}

struct Lead {
    _leadership: obsr_db::leader::Leadership,
    epoch: SchedulerEpoch,
}

impl Lead {
    async fn acquire(fixture: &Fixture) -> Result<Self> {
        Self::acquire_target(fixture, &fixture.target).await
    }

    async fn acquire_target(fixture: &Fixture, target: &Target) -> Result<Self> {
        let arch = &target.arch;
        let leadership = LeaderElector::new(fixture.db.db())
            .acquire(&SchedulerEpoch::election_name(arch), "build-facade-test")
            .await?
            .context("fixture scheduler leadership")?;
        Ok(Self {
            epoch: SchedulerEpoch {
                arch: arch.clone(),
                epoch: leadership.epoch(),
            },
            _leadership: leadership,
        })
    }

    async fn snapshot<'status>(
        &self,
        fixture: &Fixture,
        state: RepoStateCode,
        details: Option<&str>,
        dirty: bool,
        packages: impl IntoIterator<Item = (&'status MultibuildName, PackageCode, Option<&'status str>)>,
    ) -> Result<()> {
        let mut tx = fixture.db.db().pool().begin().await?;
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &self.epoch,
                &fixture.target,
                &PrpaStateUpdate {
                    state,
                    details: details.map(str::to_owned),
                    dirty,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: packages
                            .into_iter()
                            .map(|(name, code, details)| {
                                (
                                    name.clone(),
                                    PackageStatus {
                                        code,
                                        details: details.map(str::to_owned),
                                    },
                                )
                            })
                            .collect(),
                    },
                    lastcheck: None,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn enqueue(
        &self,
        fixture: &Fixture,
        package: &MultibuildName,
        sign: bool,
        bcnt: i32,
    ) -> Result<JobId> {
        self.enqueue_target(fixture, &fixture.target, package, sign, bcnt)
            .await
    }

    async fn enqueue_target(
        &self,
        fixture: &Fixture,
        target: &Target,
        package: &MultibuildName,
        sign: bool,
        bcnt: i32,
    ) -> Result<JobId> {
        let mut tx = fixture.db.db().pool().begin().await?;
        let id = PgBuildJobs
            .create(
                &mut tx,
                &self.epoch,
                NewBuildJob {
                    recipe_type: None,
                    recipe_max_jobs: None,
                    target,
                    package_name: package,
                    job_name: &format!("{package}-{bcnt}"),
                    srcmd5: &SOURCE.parse()?,
                    meta: "",
                    meta_md5: &meta_md5(""),
                    verifymd5: None,
                    rev: None,
                    versrel: &format!("1-{bcnt}"),
                    bcnt,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    sign,
                    dispatch_score: 0.0,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(id)
    }
}

async fn claim(fixture: &Fixture) -> Result<JobLease> {
    claim_target(fixture, &fixture.target).await
}

async fn claim_target(fixture: &Fixture, target: &Target) -> Result<JobLease> {
    let arch = &target.arch;
    Ok(PgBuildJobQueue::new(fixture.db.db())
        .claim(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: arch.clone(),
                host_arch: arch.clone(),
                session_id: "session".into(),
            },
            1,
            Duration::from_secs(60),
            "worker",
        )
        .await?
        .pop()
        .context("fixture job ready")?
        .item
        .lease)
}

async fn finish(fixture: &Fixture, lease: JobLease, outcome: &BuildOutcome) -> Result<()> {
    let mut tx = fixture.db.db().pool().begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, lease, outcome, &[])
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn consumer<E: EventPayload>(fixture: &Fixture) -> Result<EventConsumer> {
    Ok(
        EventConsumer::register(fixture.db.db().pool(), E::TYPE, Some(&[E::TYPE.to_owned()]))
            .await?,
    )
}

async fn abort_event_count(fixture: &Fixture) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
            .bind(RepoAbortV4::TYPE)
            .fetch_one(fixture.db.db().pool())
            .await?,
    )
}

// Transactions in other test databases can hold back the cluster-wide snapshot xmin.
async fn wait_for_events(consumer: &EventConsumer) -> Result<Vec<Event>> {
    timeout(Duration::from_secs(5), async {
        loop {
            let events = read_events(consumer).await?;
            if !events.is_empty() {
                return Ok(events);
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("no outbox events became visible within 5s")?
}

async fn read_events(consumer: &EventConsumer) -> Result<Vec<Event>> {
    let batch = consumer
        .begin(NonZeroU32::new(64).context("nonzero outbox limit")?)
        .await?;
    let events = batch
        .events()
        .iter()
        .map(|event| {
            Event::decode(
                &event.kind,
                event.version.try_into()?,
                event.payload.clone(),
            )
            .map_err(anyhow::Error::from)
        })
        .collect::<Result<_>>()?;
    batch.commit().await?;
    Ok(events)
}

async fn status(fixture: &Fixture, query: &ResultQuery) -> Result<RepositoryResult> {
    let result = fixture.backend.status(query).await?;
    let [target]: [_; 1] = result.results.try_into().expect("fixture has one target");
    Ok(target)
}

fn result_xml(result: RepositoryResult) -> Result<String> {
    Ok(obsr_model::xml::to_string(&ResultList {
        results: vec![result],
        ..ResultList::default()
    })?)
}

fn package_status<'result>(
    result: &'result RepositoryResult,
    name: &str,
) -> Result<(PackageCode, &'result [String])> {
    let status = package_entry(result, name)?;
    let code = status
        .code
        .clone()
        .with_context(|| format!("missing status code for {name}"))?;
    Ok((code, &status.details))
}

fn package_entry<'result>(
    result: &'result RepositoryResult,
    name: &str,
) -> Result<&'result BuildStatus> {
    result
        .entries
        .iter()
        .find_map(|entry| {
            let ResultEntry::Status(status) = entry else {
                return None;
            };
            (status.package.as_ref()?.as_str() == name).then_some(status)
        })
        .with_context(|| format!("missing status for {name}"))
}
