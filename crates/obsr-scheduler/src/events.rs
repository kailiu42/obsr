//! Durable outbox processing and translation to scheduler lookat priorities.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use anyhow::{Context as _, Result};
use obsr_db::build::SchedulerEpoch;
use obsr_db::build::jobs::{BuildJobRepository, CancelMode, PgBuildJobs};
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository, PrpaStateUpdate};
use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::events::{Event as OutboxEvent, EventConsumer};
use obsr_model::events::{
    BuildCancelledV1, BuildFinishedV1, Event, EventPayload, ProjectChangedV1, RepoAbortV1,
    RepoRebuildV1, RepoScanV1, RepoWipeV1, SourceChangedV1,
};
use obsr_model::types::Arch;
use sqlx::{Connection as _, PgPool, PgTransaction};

use crate::checker::Checker;
use crate::core::lookat::{Lookat, Priority};
use crate::state::ArchState;

const BATCH_SIZE: NonZeroU32 = NonZeroU32::new(64).expect("event batch size is nonzero");
// A kind skipped by this group cannot be recovered by changing this filter.
const KINDS: [&str; 8] = [
    SourceChangedV1::TYPE,
    ProjectChangedV1::TYPE,
    BuildFinishedV1::TYPE,
    BuildCancelledV1::TYPE,
    RepoRebuildV1::TYPE,
    RepoWipeV1::TYPE,
    RepoAbortV1::TYPE,
    RepoScanV1::TYPE,
];

pub(crate) async fn consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = KINDS.map(str::to_owned);
    Ok(EventConsumer::register(pool, &format!("scheduler:{arch}:v1"), Some(&kinds)).await?)
}

pub(crate) async fn process_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
) -> Result<bool> {
    let mut batch = consumer
        .begin(BATCH_SIZE)
        .await
        .context("read scheduler outbox")?;
    let mut counts = [0_u64; KINDS.len()];
    let has_more = batch.events().len() == BATCH_SIZE.get() as usize;
    {
        let (records, conn) = batch.parts();
        // The connection is already in the cursor transaction. A savepoint
        // lends the build repositories a transaction without splitting commit.
        let mut tx = conn.begin().await?;
        epoch.fence(&mut tx).await?;

        let mut decoded = Vec::with_capacity(records.len());
        let mut changed_projects = BTreeSet::new();
        let mut links_changed = false;
        for record in records {
            let Some(event) = decode(record) else {
                continue;
            };
            if let Some(index) = KINDS.iter().position(|&kind| kind == record.kind) {
                counts[index] += 1;
            }
            match &event {
                Event::ProjectChangedV1(event) => {
                    changed_projects.insert(event.project.clone());
                    links_changed = true;
                }
                Event::SourceChangedV1(_) => links_changed = true,
                _ => {}
            }
            decoded.push(event);
        }
        if links_changed {
            checker.invalidate_links();
        }

        let mut dirty = BTreeSet::new();
        if !changed_projects.is_empty() {
            for project in &changed_projects {
                dirty.extend(state.project_affected(project));
            }
            // Load live metadata rather than replaying historical project
            // mutations. A deleted project may already have been recreated.
            state.reload(&mut tx, &epoch.arch).await?;
            dirty.retain(|id| state.targets.contains_key(id));
            for project in &changed_projects {
                dirty.extend(state.project_affected(project));
            }
            for &id in &dirty {
                queue.push(id, Priority::High);
            }
        }
        for event in decoded {
            apply(event, epoch, state, queue, &mut dirty, &mut tx).await?;
        }
        if !dirty.is_empty() {
            PgPrpaState
                .mark_dirty(&mut tx, epoch, &state.durable_targets(&dirty))
                .await?;
            for id in dirty {
                if let Some(previous) = state.states.get_mut(&id) {
                    previous.dirty = true;
                }
            }
        }
        tx.commit().await?;
    }
    batch
        .commit()
        .await
        .context("acknowledge scheduler outbox")?;
    for (kind, count) in KINDS.into_iter().zip(counts) {
        if count != 0 {
            metrics::counter!("obsr_scheduler_events_total", "kind" => kind).increment(count);
        }
    }
    Ok(has_more)
}

fn decode(record: &OutboxEvent) -> Option<Event> {
    let decoded = u16::try_from(record.version)
        .ok()
        .map(|version| Event::decode(&record.kind, version, record.payload.clone()));
    match decoded {
        Some(Ok(Event::Unknown { .. })) | None => {
            tracing::warn!(event_id = record.id, kind = %record.kind, version = record.version, "skipping unsupported scheduler event");
            None
        }
        Some(Err(error)) => {
            tracing::warn!(event_id = record.id, kind = %record.kind, %error, "skipping invalid scheduler event");
            None
        }
        Some(Ok(event)) => Some(event),
    }
}

async fn apply(
    event: Event,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    dirty: &mut BTreeSet<i64>,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    match event {
        Event::SourceChangedV1(event) => {
            for id in state.repositories(&event.project, None) {
                queue.push(id, Priority::High);
                dirty.insert(id);
            }
            for id in state.link_dependents(&event.project, &event.package) {
                queue.push(id, Priority::Med);
            }
        }
        Event::BuildFinishedV1(event) if event.arch == epoch.arch => {
            if let Some(id) = state
                .repositories(&event.project, Some(&event.repository))
                .next()
            {
                queue.push(id, Priority::Med);
                for dependent in state.path_dependents(id) {
                    queue.push(dependent, Priority::Next);
                }
            }
        }
        Event::BuildCancelledV1(event) if event.arch == epoch.arch => {
            for id in state.repositories(&event.project, Some(&event.repository)) {
                queue.push(id, Priority::Med);
            }
        }
        Event::RepoRebuildV1(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            let ids: Vec<_> = state
                .repositories(&event.project, event.repository.as_ref())
                .collect();
            for id in ids {
                queue.push(id, Priority::High);
                dirty.insert(id);
                if let Some(previous) = state.states.get_mut(&id)
                    && clear_exhaustion(previous, &event)
                {
                    previous.dirty = true;
                    PgPrpaState
                        .store_if_changed(tx, epoch, &state.targets[&id].target, previous)
                        .await?;
                }
            }
        }
        Event::RepoWipeV1(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            for id in state.repositories(&event.project, event.repository.as_ref()) {
                queue.push(id, Priority::High);
                dirty.insert(id);
            }
        }
        Event::RepoScanV1(event) if event.arch == epoch.arch => {
            if let Some(id) = state
                .repositories(&event.project, Some(&event.repository))
                .next()
            {
                queue.push(id, Priority::High);
                dirty.insert(id);
                for dependent in state.path_dependents(id) {
                    queue.push(dependent, Priority::Next);
                }
            }
        }
        Event::RepoAbortV1(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            abort(&event, epoch, state, queue, tx).await?;
        }
        _ => {}
    }
    Ok(())
}

fn matches_arch(filter: Option<&Arch>, arch: &Arch) -> bool {
    filter.is_none_or(|filter| filter == arch)
}

fn clear_exhaustion(state: &mut PrpaStateUpdate, scope: &RepoRebuildV1) -> bool {
    let Some(records) = state
        .lastcheck
        .as_mut()
        .and_then(|lastcheck| lastcheck.get_mut("exhausted"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return false;
    };
    let prior = records.len();
    records.retain(|name, _| {
        if scope
            .package
            .as_ref()
            .is_some_and(|package| name != package.as_str())
        {
            return true;
        }
        scope.code.as_ref().is_some_and(|code| {
            !state
                .packstatus
                .packages
                .iter()
                .any(|(package, status)| package.as_str() == name && &status.code == code)
        })
    });
    records.len() != prior
}

async fn abort(
    event: &RepoAbortV1,
    epoch: &SchedulerEpoch,
    state: &ArchState,
    queue: &mut Lookat,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    for id in state.repositories(&event.project, event.repository.as_ref()) {
        queue.push(id, Priority::Med);
        let target = &state.targets[&id].target;
        if let Some(package) = &event.package {
            PgBuildJobs
                .cancel_package(tx, epoch, target, package, CancelMode::Kill)
                .await?;
        } else {
            let jobs = list_target_jobs(tx, target).await?;
            for job in jobs {
                use obsr_db::build::jobs::BuildJobState::{Building, Dispatched, Scheduled};
                if matches!(job.state, Scheduled | Dispatched | Building) {
                    PgBuildJobs
                        .cancel_package(tx, epoch, target, &job.package_name, CancelMode::Kill)
                        .await?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use anyhow::Result;
    use obsr_db::build::Target;
    use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, CancelMode, PgBuildJobs};
    use obsr_db::build::prpa_state::{
        PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
    };
    use obsr_db::events::{NewEvent, append};
    use obsr_db::testing::TestDb;
    use obsr_model::events::{Event, EventPayload, RepoAbortV1, RepoRebuildV1, RepoScanV1};
    use obsr_model::types::{PackageCode, ProjectName, RepoStateCode};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardRouter,
        StorageClient,
    };
    use serde_json::json;

    use super::{apply, clear_exhaustion, consumer, process_batch};
    use crate::checker::Checker;
    use crate::core::lookat::{Lookat, Priority};
    use crate::runtime::fixtures::Fixture;
    use crate::state::ArchState;

    struct NoStorage;

    impl ShardCatalog for NoStorage {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn placement<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test]
    async fn scans_queue_the_matching_arch_and_revisit_path_dependents() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let dependent = Target {
            repository_id: sqlx::query_scalar(
                "INSERT INTO repositories (project_id, name)
                 SELECT project_id, 'dependent' FROM repositories WHERE id = $1 RETURNING id",
            )
            .bind(fixture.target.repository_id)
            .fetch_one(&mut *tx)
            .await?,
            arch: fixture.target.arch.clone(),
        };
        sqlx::query(
            "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, $2, 0)",
        )
        .bind(dependent.repository_id)
        .bind(dependent.arch.as_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
             VALUES ($1, 'path', 0, $2)",
        )
        .bind(dependent.repository_id)
        .bind(fixture.target.repository_id)
        .execute(&mut *tx)
        .await?;
        let clean = PrpaStateUpdate {
            state: RepoStateCode::Finished,
            details: None,
            dirty: false,
            packstatus: PackStatusSnapshot {
                format: 1,
                packages: BTreeMap::new(),
            },
            lastcheck: None,
        };
        for target in [&fixture.target, &dependent] {
            PgPrpaState
                .store_if_changed(&mut tx, &fixture.epoch, target, &clean)
                .await?;
        }
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let storage = StorageClient::new(
            ShardRouter::new(Arc::new(NoStorage)),
            ServiceToken::new(temp.path().join("unused-token")),
        )?;
        let checker = Checker::new(pool.clone(), storage, temp.path().into());
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let id = fixture.target.repository_id;
        for (arch, matching) in [("aarch64", false), ("x86_64", true)] {
            let event = RepoScanV1::new(format!("Project/standard/{arch}").parse()?);
            let payload = serde_json::to_value(event)?;
            let mut conn = pool.acquire().await?;
            append(
                &mut conn,
                &NewEvent {
                    kind: RepoScanV1::TYPE,
                    version: i16::try_from(RepoScanV1::VERSION)?,
                    payload: &payload,
                },
            )
            .await?;
            drop(conn);
            process_batch(&consumer, &fixture.epoch, &mut state, &mut queue, &checker).await?;
            assert_eq!(state.states[&id].dirty, matching);
            assert!(!state.states[&dependent.repository_id].dirty);
            if matching {
                assert_eq!(queue.len(Priority::High), 1);
                assert_eq!(queue.len(Priority::Next), 1);
                assert_eq!(queue.pop(0), Some(id));
                assert_eq!(queue.pop(0), Some(dependent.repository_id));
                let mut conn = pool.acquire().await?;
                let stored = PgPrpaState.load(&mut conn, &fixture.target).await?;
                assert!(stored.expect("persisted repository state").content.dirty);
            }
            assert_eq!(queue.pop(0), None);
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn abort_kills_only_the_selected_package_and_queues_the_repository() {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await.expect("begin job seed");
        let aborted = fixture.job(&mut tx, "selected").await;
        let unaffected = fixture.job(&mut tx, "unaffected").await;
        tx.commit().await.expect("commit jobs");

        let mut tx = pool.begin().await.expect("begin abort processing");
        let mut state = ArchState::default();
        state
            .reload(&mut tx, &fixture.epoch.arch)
            .await
            .expect("load target");
        let mut queue = Lookat::default();
        let mut abort = RepoAbortV1::new("Project".parse().expect("valid project"));
        abort.package = Some("selected".parse().expect("valid package"));
        apply(
            Event::RepoAbortV1(abort),
            &fixture.epoch,
            &mut state,
            &mut queue,
            &mut BTreeSet::new(),
            &mut tx,
        )
        .await
        .expect("apply scoped abort");
        tx.commit().await.expect("commit abort");

        let mut conn = pool.acquire().await.expect("load job states");
        let cancelled = PgBuildJobs
            .locate(&mut conn, aborted)
            .await
            .expect("locate cancelled job")
            .expect("job exists");
        assert_eq!(cancelled.state, BuildJobState::Cancelled);
        assert_eq!(cancelled.cancel_mode, Some(CancelMode::Kill));
        let remaining = PgBuildJobs
            .locate(&mut conn, unaffected)
            .await
            .expect("locate unaffected job")
            .expect("job exists");
        assert_eq!(remaining.state, BuildJobState::Scheduled);
        assert_eq!(queue.pop(0), Some(fixture.target.repository_id));
        drop(conn);
        drop(fixture);
        test.close().await;
    }

    #[test]
    fn rebuild_clears_exhaustion_only_for_the_selected_package_and_status() {
        let pkg = "pkg".parse().expect("valid package name");
        let mut state = PrpaStateUpdate {
            state: RepoStateCode::Building,
            details: None,
            dirty: false,
            packstatus: PackStatusSnapshot {
                format: 1,
                packages: BTreeMap::from([(
                    pkg,
                    PackageStatus {
                        code: PackageCode::Failed,
                        details: None,
                    },
                )]),
            },
            lastcheck: Some(json!({
                "exhausted": {"pkg": {"job": 1}, "other": {"job": 2}},
                "notready": ["pending"],
            })),
        };
        let mut rebuild = RepoRebuildV1::new("Project".parse().expect("valid project"));
        rebuild.package = Some("pkg".parse().expect("valid package name"));
        rebuild.code = Some(PackageCode::Succeeded);
        assert!(!clear_exhaustion(&mut state, &rebuild));
        rebuild.code = Some(PackageCode::Failed);
        assert!(clear_exhaustion(&mut state, &rebuild));
        assert_eq!(
            state.lastcheck,
            Some(json!({"exhausted": {"other": {"job": 2}}, "notready": ["pending"]}))
        );
    }
}
