//! Durable outbox processing and translation to scheduler lookat priorities.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::num::NonZeroU32;

use anyhow::{Context as _, Result};
use obsr_db::build::aggregate::PgAggregateInputs;
use obsr_db::build::history::{JobHistoryFilter, job_history};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CancelMode, CancelScope, JobAttempt, PgBuildJobs,
    cancel_package_job, kill_building_job,
};
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository, PrpaStateUpdate};
use obsr_db::build::scc::ledger::{self, Completion, CompletionStatus};
use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::events::{Event as OutboxEvent, EventConsumer};
use obsr_db::source::meta::RepositoryPathKind;
use obsr_db::yocto::config;
use obsr_db::yocto::rebuilds::request_rebuild;
use obsr_model::events::{
    AbortMode, ArtifactTransferredV1, BuildCancelledV1, BuildFinishedV1, Event, EventPayload,
    LayerSyncedV1, ProjectChangedV1, RepoAbortV1, RepoAbortV2, RepoAbortV3, RepoAbortV4,
    RepoRebuildV1, RepoScanV1, RepoWipeV1, SccPolicyChangedV1, SccRunStoppedV1, SccSlotSettledV1,
    SourceChangedV1, SourceServiceChangedV1, YoctoConfigChangedV1, YoctoPlanRequestedV1,
};
use obsr_model::types::{
    Arch, MultibuildName, PackageCode, PackageName, ProjectName, Prpa, RepoName,
};
use obsr_model::yocto::{YoctoConfig, YoctoRole};
use sqlx::{Connection as _, PgConnection, PgPool, PgTransaction};
use time::OffsetDateTime;

use crate::checker::Checker;
use crate::core::lookat::{Lookat, Priority};
use crate::state::{ArchState, empty_dirty_state, record_scc_operator_event};
use crate::status::BuildAverage;

const BATCH_SIZE: NonZeroU32 = NonZeroU32::new(64).expect("event batch size is nonzero");
const REBUILD_UNITS_PER_BATCH: usize = 256;
// A kind skipped by this group cannot be recovered by changing this filter.
const KINDS: [&str; 8] = [
    SourceChangedV1::TYPE,
    ProjectChangedV1::TYPE,
    BuildFinishedV1::TYPE,
    BuildCancelledV1::TYPE,
    RepoRebuildV1::TYPE,
    RepoWipeV1::TYPE,
    RepoAbortV1::TYPE, // V2–V4 use the same kind.
    RepoScanV1::TYPE,
];
const SERVICE_KINDS: [&str; 1] = [SourceServiceChangedV1::TYPE];
const TRANSFER_KINDS: [&str; 1] = [ArtifactTransferredV1::TYPE];
const SCC_KINDS: [&str; 3] = [
    SccPolicyChangedV1::TYPE,
    SccSlotSettledV1::TYPE,
    SccRunStoppedV1::TYPE,
];
const YOCTO_KINDS: [&str; 3] = [
    LayerSyncedV1::TYPE,
    YoctoConfigChangedV1::TYPE,
    YoctoPlanRequestedV1::TYPE,
];

pub(crate) async fn consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = KINDS.map(str::to_owned);
    Ok(EventConsumer::register(pool, &format!("scheduler:{arch}:v1"), Some(&kinds)).await?)
}

pub(crate) async fn service_consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = SERVICE_KINDS.map(str::to_owned);
    Ok(EventConsumer::register(
        pool,
        &format!("scheduler:{arch}:source-service:v1"),
        Some(&kinds),
    )
    .await?)
}

pub(crate) async fn transfer_consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = TRANSFER_KINDS.map(str::to_owned);
    Ok(EventConsumer::register(
        pool,
        &format!("scheduler:{arch}:artifact-transfer:v1"),
        Some(&kinds),
    )
    .await?)
}

pub(crate) async fn scc_consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = SCC_KINDS.map(str::to_owned);
    Ok(EventConsumer::register(pool, &format!("scheduler:{arch}:scc:v1"), Some(&kinds)).await?)
}

pub(crate) async fn yocto_consumer(pool: &PgPool, arch: &Arch) -> Result<EventConsumer> {
    let kinds = YOCTO_KINDS.map(str::to_owned);
    // The old cursor may already have skipped retained plan requests.
    Ok(EventConsumer::register(pool, &format!("scheduler:{arch}:yocto:v2"), Some(&kinds)).await?)
}

pub(crate) async fn process_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
    buildavg: &mut BuildAverage,
) -> Result<bool> {
    process(consumer, epoch, state, queue, checker, buildavg, KINDS).await
}

pub(crate) async fn process_service_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
    buildavg: &mut BuildAverage,
) -> Result<bool> {
    process(
        consumer,
        epoch,
        state,
        queue,
        checker,
        buildavg,
        SERVICE_KINDS,
    )
    .await
}

pub(crate) async fn process_transfer_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
    buildavg: &mut BuildAverage,
) -> Result<bool> {
    process(
        consumer,
        epoch,
        state,
        queue,
        checker,
        buildavg,
        TRANSFER_KINDS,
    )
    .await
}

pub(crate) async fn process_scc_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
    buildavg: &mut BuildAverage,
) -> Result<bool> {
    process(consumer, epoch, state, queue, checker, buildavg, SCC_KINDS).await
}

pub(crate) async fn process_yocto_batch(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &ArchState,
    queue: &mut Lookat,
) -> Result<bool> {
    let mut batch = consumer
        .begin(BATCH_SIZE)
        .await
        .context("read scheduler Yocto outbox")?;
    let has_more = batch.events().len() == BATCH_SIZE.get() as usize;
    let mut counts = [0_u64; YOCTO_KINDS.len()];
    let mut wake = BTreeSet::new();
    if !batch.events().is_empty() {
        let (records, conn) = batch.parts();
        let mut tx = conn.begin().await?;
        epoch.fence(&mut tx).await?;
        let mut synced = BTreeSet::new();
        for record in records {
            match decode(record) {
                Some(Event::LayerSyncedV1(event)) => {
                    synced.insert(event.project);
                    counts[0] += 1;
                }
                Some(Event::YoctoConfigChangedV1(event)) => {
                    wake.extend(state.repositories(&event.project, None));
                    counts[1] += 1;
                }
                Some(Event::YoctoPlanRequestedV1(event)) => {
                    if matches_arch(event.arch.as_ref(), &epoch.arch) {
                        wake.extend(
                            state
                                .repositories(&event.project, event.repository.as_ref())
                                .filter(|id| {
                                    state.targets[id].yocto_role == Some(YoctoRole::Composition)
                                }),
                        );
                    }
                    counts[2] += 1;
                }
                _ => {}
            }
        }
        if !synced.is_empty() {
            wake_layer_referrers(&mut tx, state, &synced, &mut wake).await?;
        }
        tx.commit().await?;
    }
    batch
        .commit()
        .await
        .context("acknowledge scheduler Yocto outbox")?;
    // These events prompt reconciliation, not legacy PRPA invalidation.
    for id in wake {
        queue.wake(id, Priority::High);
    }
    for (kind, count) in YOCTO_KINDS.into_iter().zip(counts) {
        if count != 0 {
            metrics::counter!("obsr_scheduler_events_total", "kind" => kind).increment(count);
        }
    }
    Ok(has_more)
}

async fn wake_layer_referrers(
    conn: &mut PgConnection,
    state: &ArchState,
    synced: &BTreeSet<ProjectName>,
    wake: &mut BTreeSet<i64>,
) -> Result<()> {
    let mut bitbake_matches = BTreeMap::new();
    for (&id, target) in &state.targets {
        if wake.contains(&id) {
            continue;
        }
        // Do not walk transitive repository paths or treat hostsystems as layers.
        if target.paths.iter().any(|path| {
            path.kind == RepositoryPathKind::Path && synced.contains(path.target.project())
        }) {
            wake.insert(id);
            continue;
        }
        let uses_synced_bitbake = match bitbake_matches.entry(target.project_id) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                // The event is a wakeup, not evidence of a current input.
                let matches = match config::get(conn, target.project_id, None)
                    .await
                    .with_context(|| format!("read live Yocto config for {}", target.project))?
                {
                    Some(revision) => {
                        let config = YoctoConfig::parse(&revision.content).with_context(|| {
                            format!("parse live Yocto config for {}", target.project)
                        })?;
                        synced.contains(&config.bitbake.project)
                    }
                    None => false,
                };
                *entry.insert(matches)
            }
        };
        if uses_synced_bitbake {
            wake.insert(id);
        }
    }
    Ok(())
}

async fn process<const N: usize>(
    consumer: &EventConsumer,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
    buildavg: &mut BuildAverage,
    kinds: [&'static str; N],
) -> Result<bool> {
    let mut batch = consumer
        .begin(BATCH_SIZE)
        .await
        .context("read scheduler outbox")?;
    let mut counts = [0_u64; N];
    let mut jobtimes = Vec::new();
    let mut stopped = Vec::new();
    let has_more = batch.events().len() == BATCH_SIZE.get() as usize;
    {
        let (records, conn) = batch.parts();
        // The savepoint inherits the cursor transaction's READ COMMITTED
        // isolation, required for aborts to recheck eligibility after a row lock wait.
        let mut tx = conn.begin().await?;
        epoch.fence(&mut tx).await?;

        let mut decoded = Vec::with_capacity(records.len());
        let mut changed_projects = BTreeSet::new();
        let mut links_changed = false;
        for record in records {
            let Some(event) = decode(record) else {
                continue;
            };
            if let Some(index) = kinds.iter().position(|&kind| kind == record.kind) {
                counts[index] += 1;
            }
            match &event {
                Event::ProjectChangedV1(event) => {
                    changed_projects.insert(event.project.clone());
                    links_changed = true;
                }
                Event::SourceChangedV1(_) | Event::SourceServiceChangedV1(_) => {
                    links_changed = true
                }
                _ => {}
            }
            decoded.push((event, record.created_at, record.id));
        }
        if links_changed {
            checker.invalidate_links();
        }

        let mut dirty = BTreeSet::new();
        if !changed_projects.is_empty() {
            dirty.extend(project_changes(state, &changed_projects));
            // Load live metadata rather than replaying historical project
            // mutations. A deleted project may already have been recreated.
            state.reload(&mut tx, &epoch.arch).await?;
            dirty.retain(|id| state.targets.contains_key(id));
            dirty.extend(project_changes(state, &changed_projects));
            for &id in &dirty {
                if state.targets[&id].yocto_role == Some(YoctoRole::Composition) {
                    queue.wake(id, Priority::High);
                } else {
                    queue.push(id, Priority::High);
                }
            }
        }
        for event in decoded {
            if let Event::ArtifactTransferredV1(event) = &event.0 {
                for target in checker.transfer_results(event.transfer_id).await? {
                    let receipt = target.receipt;
                    if receipt.attempt != event.attempt {
                        continue;
                    }
                    let source = Target {
                        repository_id: receipt.repository_id,
                        arch: receipt.arch,
                    };
                    if source.arch == epoch.arch
                        && state.targets.contains_key(&source.repository_id)
                    {
                        queue.push(source.repository_id, Priority::High);
                        dirty.insert(source.repository_id);
                        for dependent in state.path_dependents(source.repository_id) {
                            queue.push(dependent, Priority::Next);
                            dirty.insert(dependent);
                        }
                    }
                    wake_aggregates(
                        &mut tx,
                        epoch,
                        queue,
                        &mut dirty,
                        &source,
                        &receipt.producer,
                    )
                    .await?;
                }
                continue;
            }
            match event {
                (Event::SccRunStoppedV1(run), _, id) if run.arch == epoch.arch => {
                    wake_scc_target(state, queue, &mut dirty, run.repository_id);
                    stopped.push((id, run));
                }
                event => {
                    if let Some(seconds) =
                        apply(event, epoch, state, queue, &mut dirty, &mut tx).await?
                    {
                        jobtimes.push(seconds);
                    }
                }
            }
        }
        if !dirty.is_empty() {
            PgPrpaState
                .mark_dirty(&mut tx, epoch, &state.durable_targets(&dirty))
                .await?;
            for id in dirty {
                state.update_state(id, |previous| previous.dirty = true);
            }
        }
        tx.commit().await?;
    }
    batch
        .commit()
        .await
        .context("acknowledge scheduler outbox")?;
    // The ledger emits one stop record per exhausted run. Acknowledge the
    // architecture's cursor before logging so failover does not repeat it.
    for (event_id, run) in stopped {
        tracing::warn!(
            event_id,
            repository_id = run.repository_id,
            arch = %run.arch,
            generation = run.generation.0,
            run_id = run.run_id,
            wave = run.wave,
            outcome = ?run.state,
            "bounded SCC run exhausted its wave budget"
        );
    }
    for seconds in jobtimes {
        buildavg.record(seconds);
    }
    for (kind, count) in kinds.into_iter().zip(counts) {
        if count != 0 {
            metrics::counter!("obsr_scheduler_events_total", "kind" => kind).increment(count);
        }
    }
    Ok(has_more)
}

fn project_changes(state: &ArchState, projects: &BTreeSet<ProjectName>) -> BTreeSet<i64> {
    let mut dirty = BTreeSet::new();
    for project in projects {
        dirty.extend(state.project_affected(project));
        dirty.extend(state.aggregate_affected(project));
    }
    // Adding or deleting an ancestor can change the inherited signing key,
    // independent of repository paths and explicit project links.
    dirty.extend(state.targets.iter().filter_map(|(&id, target)| {
        target
            .project
            .parents()
            .any(|parent| projects.contains(parent))
            .then_some(id)
    }));
    dirty
}

async fn completed_jobtime(
    conn: &mut PgConnection,
    created_at: OffsetDateTime,
    event: BuildFinishedV1,
) -> Result<Option<i64>> {
    let target = Prpa::new(event.project, event.repository, event.arch);
    let latest = job_history(
        conn,
        &target,
        JobHistoryFilter {
            package: Some(&event.package),
            ..JobHistoryFilter::default()
        },
        1,
    )
    .await
    .context("read completed job history")?;
    Ok(latest
        .first()
        .filter(|row| {
            row.job_id == event.job_id.get()
                && u32::try_from(row.attempt) == Ok(event.attempt.get())
        })
        .map(|row| (created_at - row.ready_at).whole_seconds().max(0)))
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

fn source_changed(
    state: &ArchState,
    queue: &mut Lookat,
    dirty: &mut BTreeSet<i64>,
    project: &ProjectName,
    package: &PackageName,
) {
    for id in state.repositories(project, None) {
        queue.push(id, Priority::High);
        dirty.insert(id);
    }
    for id in state.link_dependents(project, package) {
        queue.push(id, Priority::Med);
        dirty.insert(id);
    }
    for id in state.aggregate_affected(project) {
        queue.push(id, Priority::Med);
        dirty.insert(id);
    }
}

async fn source_target(
    conn: &mut PgConnection,
    state: &ArchState,
    epoch: &SchedulerEpoch,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
) -> Result<Option<Target>> {
    if arch == &epoch.arch {
        Ok(state
            .repositories(project, Some(repository))
            .next()
            .map(|id| state.targets[&id].target.clone()))
    } else {
        Ok(resolve_target(
            conn,
            &Prpa::new(project.clone(), repository.clone(), arch.clone()),
        )
        .await?)
    }
}

async fn wake_aggregates(
    conn: &mut PgConnection,
    epoch: &SchedulerEpoch,
    queue: &mut Lookat,
    dirty: &mut BTreeSet<i64>,
    upstream: &Target,
    producer: &MultibuildName,
) -> Result<()> {
    for dependent in PgAggregateInputs
        .dependents(conn, upstream, producer)
        .await?
    {
        if dependent.target.arch == epoch.arch {
            let id = dependent.target.repository_id;
            queue.push(id, Priority::Med);
            dirty.insert(id);
        }
    }
    Ok(())
}

async fn apply(
    (event, created_at, event_id): (Event, OffsetDateTime, i64),
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
    dirty: &mut BTreeSet<i64>,
    tx: &mut PgTransaction<'_>,
) -> Result<Option<i64>> {
    match event {
        Event::SourceChangedV1(event) => {
            source_changed(state, queue, dirty, &event.project, &event.package);
        }
        Event::SourceServiceChangedV1(event) => {
            // Completion may be for a superseded run. Wake checks, but don't
            // install any revision or status from the event payload.
            source_changed(state, queue, dirty, &event.project, &event.package);
        }
        Event::SccPolicyChangedV1(event) => {
            for (&id, target) in &state.targets {
                if target.project_id == event.project_id {
                    wake_scc_target(state, queue, dirty, id);
                }
            }
        }
        Event::SccSlotSettledV1(event) if event.arch == epoch.arch => {
            // A private settlement changes the owner ledger, not any public input.
            wake_scc_target(state, queue, dirty, event.repository_id);
        }
        Event::BuildFinishedV1(event) => {
            if let Some(source) = source_target(
                tx,
                state,
                epoch,
                &event.project,
                &event.repository,
                &event.arch,
            )
            .await?
            {
                wake_aggregates(tx, epoch, queue, dirty, &source, &event.package).await?;
                if source.arch == epoch.arch {
                    queue.push(source.repository_id, Priority::Med);
                    for dependent in state.path_dependents(source.repository_id) {
                        queue.push(dependent, Priority::Next);
                    }
                }
            }
            if event.arch == epoch.arch {
                return completed_jobtime(tx, created_at, event).await;
            }
        }
        Event::BuildCancelledV1(event) => {
            if let Some(source) = source_target(
                tx,
                state,
                epoch,
                &event.project,
                &event.repository,
                &event.arch,
            )
            .await?
            {
                let owns_source = source.arch == epoch.arch;
                let is_public = if owns_source {
                    let completion = Completion::Failed(JobAttempt {
                        id: event.job_id,
                        attempt: event.attempt,
                    });
                    ledger::settle(tx, &source, completion).await? == CompletionStatus::Untracked
                } else {
                    // Only the source scheduler may settle its ledger. A missing job
                    // does not prove the notification was about a public input.
                    ledger::package_job_visibility(tx, &source, event.job_id).await? == Some(false)
                };
                if is_public {
                    wake_aggregates(tx, epoch, queue, dirty, &source, &event.package).await?;
                    if owns_source {
                        queue.push(source.repository_id, Priority::Med);
                    }
                } else if owns_source {
                    wake_scc_target(state, queue, dirty, source.repository_id);
                }
            }
        }
        Event::RepoRebuildV1(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            let ids: Vec<_> = state
                .repositories(&event.project, event.repository.as_ref())
                .filter(|&id| event.repository_id.is_none_or(|expected| expected == id))
                .collect();
            for id in ids {
                let target = &state.targets[&id];
                match target.yocto_role {
                    Some(YoctoRole::Composition) => {
                        if rebuild_composition(tx, epoch, &target.target, &event).await? {
                            queue.wake(id, Priority::High);
                        }
                        continue;
                    }
                    Some(YoctoRole::Layer | YoctoRole::Bitbake) => continue,
                    None => {}
                }
                queue.push(id, Priority::High);
                dirty.insert(id);
                store_operator_update(tx, epoch, state, id, |previous| {
                    let reset = record_rebuild(previous, &event, event_id)?;
                    Ok(clear_exhaustion(previous, &event)
                        | rebuild_release(previous, &event)
                        | clear_queued_inputs(previous, &event)
                        | reset)
                })
                .await?;
            }
        }
        Event::RepoWipeV1(event) => {
            if let Some(repository_id) = event.repository_id {
                if matches_arch(event.arch.as_ref(), &epoch.arch) {
                    if let Some(target) = state.targets.get(&repository_id).filter(|target| {
                        target.project == event.project
                            && event
                                .repository
                                .as_ref()
                                .is_none_or(|repo| repo == &target.repository)
                    }) {
                        queue.push(repository_id, Priority::High);
                        dirty.insert(repository_id);
                        if let Some(package) = &event.package {
                            wake_aggregates(tx, epoch, queue, dirty, &target.target, package)
                                .await?;
                        }
                        record_wipe(tx, epoch, state, repository_id, &event, event_id).await?;
                    }
                } else if let (Some(repo), Some(arch), Some(package)) =
                    (&event.repository, &event.arch, &event.package)
                    && let Some(source) =
                        source_target(tx, state, epoch, &event.project, repo, arch).await?
                    && source.repository_id == repository_id
                {
                    wake_aggregates(tx, epoch, queue, dirty, &source, package).await?;
                }
                return Ok(None);
            }
            if matches_arch(event.arch.as_ref(), &epoch.arch) {
                let ids: Vec<_> = state
                    .repositories(&event.project, event.repository.as_ref())
                    .collect();
                for id in ids {
                    queue.push(id, Priority::High);
                    dirty.insert(id);
                    record_wipe(tx, epoch, state, id, &event, event_id).await?;
                }
            }
            // Broad wipes do not enumerate the producers that disappeared.
            for id in state.aggregate_affected(&event.project) {
                queue.push(id, Priority::Med);
                dirty.insert(id);
            }
            if let (Some(repo), Some(arch), Some(package)) =
                (&event.repository, &event.arch, &event.package)
                && let Some(source) =
                    source_target(tx, state, epoch, &event.project, repo, arch).await?
            {
                wake_aggregates(tx, epoch, queue, dirty, &source, package).await?;
            }
        }
        Event::RepoScanV1(event) => {
            if event.arch == epoch.arch
                && let Some(id) = state
                    .repositories(&event.project, Some(&event.repository))
                    .next()
            {
                queue.push(id, Priority::High);
                dirty.insert(id);
                for dependent in state.path_dependents(id) {
                    queue.push(dependent, Priority::Next);
                }
            }
            for id in state.aggregate_affected(&event.project) {
                queue.push(id, Priority::Med);
                dirty.insert(id);
            }
        }
        Event::RepoAbortV1(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            abort(&event.into(), epoch, state, queue, tx).await?;
        }
        Event::RepoAbortV2(event) if matches_arch(event.arch.as_ref(), &epoch.arch) => {
            abort(&event, epoch, state, queue, tx).await?;
        }
        Event::RepoAbortV3(event) if event.target.arch() == &epoch.arch => {
            abort_selected(&event, epoch, state, queue, tx).await?;
        }
        Event::RepoAbortV4(event) if event.target.arch() == &epoch.arch => {
            abort_running_attempt(&event, epoch, state, queue, tx).await?;
        }
        _ => {}
    }
    Ok(None)
}

fn matches_arch(filter: Option<&Arch>, arch: &Arch) -> bool {
    filter.is_none_or(|filter| filter == arch)
}

fn wake_scc_target(state: &ArchState, queue: &mut Lookat, dirty: &mut BTreeSet<i64>, id: i64) {
    if state.targets.contains_key(&id) {
        queue.wake(id, Priority::High);
        dirty.insert(id);
    }
}

async fn store_operator_update(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    id: i64,
    update: impl FnOnce(&mut PrpaStateUpdate) -> Result<bool>,
) -> Result<()> {
    let update = |previous: &mut PrpaStateUpdate| {
        let changed = update(previous)?;
        previous.dirty |= changed;
        Ok::<_, anyhow::Error>(changed)
    };
    match state.state(id) {
        Some(_) => {
            if state.update_state(id, update).transpose()? == Some(true) {
                let previous = state.state(id).context("missing changed operator state")?;
                PgPrpaState
                    .store_if_changed(tx, epoch, &state.targets[&id].target, previous)
                    .await?;
            }
        }
        None => {
            let mut previous = empty_dirty_state();
            if update(&mut previous)? {
                PgPrpaState
                    .store_if_changed(tx, epoch, &state.targets[&id].target, &previous)
                    .await?;
                state.set_state(id, previous);
            }
        }
    }
    Ok(())
}

fn record_rebuild(
    previous: &mut PrpaStateUpdate,
    scope: &RepoRebuildV1,
    event_id: i64,
) -> Result<bool> {
    let Some(code) = &scope.code else {
        return record_scc_operator_event(
            &mut previous.lastcheck,
            scope.package.as_ref(),
            event_id,
        );
    };
    if let Some(package) = &scope.package {
        let reported = previous
            .packstatus
            .packages
            .get(package)
            .map_or(&PackageCode::Unknown, |status| &status.code);
        if reported != code {
            return Ok(false);
        }
        return record_scc_operator_event(&mut previous.lastcheck, Some(package), event_id);
    }
    let mut changed = false;
    for (name, status) in &previous.packstatus.packages {
        if &status.code == code {
            changed |= record_scc_operator_event(&mut previous.lastcheck, Some(name), event_id)?;
        }
    }
    Ok(changed)
}

async fn record_wipe(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    id: i64,
    event: &RepoWipeV1,
    event_id: i64,
) -> Result<()> {
    if state.targets[&id].yocto_role.is_none() {
        store_operator_update(tx, epoch, state, id, |previous| {
            record_scc_operator_event(&mut previous.lastcheck, event.package.as_ref(), event_id)
        })
        .await?;
    }
    Ok(())
}

async fn rebuild_composition(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    event: &RepoRebuildV1,
) -> Result<bool> {
    let Some(state) = PgPrpaState.load(tx, target).await? else {
        return Ok(false);
    };
    let units: Vec<_> = state
        .content
        .packstatus
        .packages
        .into_iter()
        .filter_map(|(unit, status)| {
            (event.package.as_ref().is_none_or(|filter| filter == &unit)
                && event
                    .code
                    .as_ref()
                    .is_none_or(|filter| filter == &status.code))
            .then_some(unit)
        })
        .collect();
    for chunk in units.chunks(REBUILD_UNITS_PER_BATCH) {
        request_rebuild(tx, epoch, target, chunk).await?;
    }
    Ok(!units.is_empty())
}

fn rebuild_release(state: &mut PrpaStateUpdate, scope: &RepoRebuildV1) -> bool {
    let Some(check) = state
        .lastcheck
        .as_mut()
        .and_then(serde_json::Value::as_object_mut)
    else {
        return false;
    };
    let receipts = check
        .get("release_transfers")
        .and_then(serde_json::Value::as_object);
    let candidates: Vec<_> = state
        .packstatus
        .packages
        .iter()
        .filter_map(|(name, status)| {
            let named = scope.package.as_ref() == Some(name);
            let receipt = receipts.and_then(|items| items.get(name.as_str()));
            ((named || (scope.package.is_none() && receipt.is_some()))
                && scope.code.as_ref().is_none_or(|code| code == &status.code))
            .then(|| (name.to_string(), receipt.cloned().unwrap_or_default()))
        })
        .collect();
    if candidates.is_empty() {
        return false;
    }
    let overrides = check
        .entry("release_rebuild")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(overrides) = overrides.as_object_mut() {
        overrides.extend(candidates);
    }
    true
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

fn clear_queued_inputs(state: &mut PrpaStateUpdate, scope: &RepoRebuildV1) -> bool {
    let Some(records) = state
        .lastcheck
        .as_mut()
        .and_then(|lastcheck| lastcheck.get_mut("queued_inputs"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return false;
    };
    let prior = records.len();
    records.retain(|name, _| {
        scope
            .package
            .as_ref()
            .is_some_and(|package| name != package.as_str())
            || scope.code.as_ref().is_some_and(|code| {
                // Match the backend's reported code when the snapshot has no entry.
                state
                    .packstatus
                    .packages
                    .get(name.as_str())
                    .map_or(&PackageCode::Unknown, |status| &status.code)
                    != code
            })
    });
    records.len() != prior
}

async fn abort(
    event: &RepoAbortV2,
    epoch: &SchedulerEpoch,
    state: &ArchState,
    queue: &mut Lookat,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    for id in state.repositories(&event.project, event.repository.as_ref()) {
        queue.push(id, Priority::Med);
        let target = &state.targets[&id].target;
        if let Some(package) = &event.package {
            cancel(tx, epoch, target, package, event.mode).await?;
        } else {
            for job in list_target_jobs(tx, target).await? {
                use BuildJobState::{Building, Dispatched, Scheduled};
                if matches!(
                    (event.mode, job.state),
                    (_, Building | Dispatched) | (AbortMode::Kill, Scheduled)
                ) {
                    cancel(tx, epoch, target, &job.package_name, event.mode).await?;
                }
            }
        }
    }
    Ok(())
}

async fn cancel(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    package: &MultibuildName,
    mode: AbortMode,
) -> Result<()> {
    match mode {
        AbortMode::Kill => {
            PgBuildJobs
                .cancel_package(tx, epoch, target, package, CancelMode::Kill)
                .await?;
        }
        AbortMode::Restart => {
            PgBuildJobs
                .cancel_live_package(tx, epoch, target, package, CancelMode::Discard)
                .await?;
        }
    }
    Ok(())
}

pub(crate) async fn abort_selected(
    event: &RepoAbortV3,
    epoch: &SchedulerEpoch,
    state: &ArchState,
    queue: &mut Lookat,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    let id = event.repository_id;
    let Some(target) = state.targets.get(&id).filter(|target| {
        &target.project == event.target.project() && &target.repository == event.target.repository()
    }) else {
        tracing::debug!(repository_id = id, target = %event.target, "skipping stale abort target");
        metrics::counter!("obsr_scheduler_stale_abort_jobs_total")
            .increment(event.jobs.len() as u64);
        return Ok(());
    };
    let (scope, mode) = match event.mode {
        AbortMode::Kill => (CancelScope::Runnable, CancelMode::Kill),
        AbortMode::Restart => (CancelScope::Live, CancelMode::Discard),
    };
    let mut changed = false;
    let mut stale = 0;
    for job in &event.jobs {
        let cancelled = match target.yocto_role {
            Some(YoctoRole::Composition) if mode == CancelMode::Kill => {
                match PgBuildJobs.yocto_job(tx, job.job_id).await? {
                    Some(observed) => PgBuildJobs
                        .cancel_yocto(
                            tx,
                            epoch,
                            &target.target,
                            observed.job,
                            Some(&job.package),
                            mode,
                        )
                        .await?
                        .is_some(),
                    None => false,
                }
            }
            Some(_) => false,
            None => cancel_package_job(
                tx,
                epoch,
                &target.target,
                &job.package,
                job.job_id,
                scope,
                mode,
            )
            .await?
            .is_some(),
        };
        if cancelled {
            changed = true;
        } else {
            tracing::debug!(repository_id = id, job_id = %job.job_id, "skipping stale abort job");
            stale += 1;
        }
    }
    if stale != 0 {
        metrics::counter!("obsr_scheduler_stale_abort_jobs_total").increment(stale);
    }
    if changed {
        if target.yocto_role == Some(YoctoRole::Composition) {
            queue.wake(id, Priority::Med);
        } else {
            queue.push(id, Priority::Med);
        }
    }
    Ok(())
}

async fn abort_running_attempt(
    event: &RepoAbortV4,
    epoch: &SchedulerEpoch,
    state: &ArchState,
    queue: &mut Lookat,
    tx: &mut PgTransaction<'_>,
) -> Result<()> {
    let id = event.repository_id;
    let Some(target) = state.targets.get(&id).filter(|target| {
        &target.project == event.target.project()
            && &target.repository == event.target.repository()
            && matches!(target.yocto_role, None | Some(YoctoRole::Composition))
    }) else {
        tracing::debug!(repository_id = id, target = %event.target, "skipping stale abort target");
        metrics::counter!("obsr_scheduler_stale_abort_jobs_total").increment(1);
        return Ok(());
    };
    let job = JobAttempt {
        id: event.job_id,
        attempt: event.attempt,
    };
    if kill_building_job(tx, epoch, &target.target, &event.package, job)
        .await?
        .is_none()
    {
        tracing::debug!(repository_id = id, job_id = %job.id, "skipping stale abort job attempt");
        metrics::counter!("obsr_scheduler_stale_abort_jobs_total").increment(1);
    } else if target.yocto_role == Some(YoctoRole::Composition) {
        queue.wake(id, Priority::Med);
    } else {
        queue.push(id, Priority::Med);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    mod aggregate_cancellation;
    mod check_meta;

    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::{Context as _, Result};
    use md5::{Digest as _, Md5};
    use obsr_db::build::Target;
    use obsr_db::build::jobs::{
        BuildJobRepository, BuildJobSelector, BuildJobState, CancelMode, CommitStatus, JobAttempt,
        JobLease, MatchCursor, PgBuildJobQueue, PgBuildJobs,
    };
    use obsr_db::build::prpa_state::{
        PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
    };
    use obsr_db::events::{EventConsumer, NewEvent, append};
    use obsr_db::source::meta::{FlagSpec, RepositoryPathKind, RepositoryPathSpec, RepositorySpec};
    use obsr_db::source::packages::{PackageRepository, PgPackages};
    use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
    use obsr_db::source::revisions::{
        NewRevision, PgSources, PseudoEntry, SourceRepository, TreeEntry,
    };
    use obsr_db::storage::{
        NewStorageShard, PgStorageShards, ShardDefault, ShardKind as DbShardKind,
        StorageShardRepository,
    };
    use obsr_db::testing::TestDb;
    use obsr_db::yocto::config::{self, NewYoctoConfig};
    use obsr_db::yocto::plans;
    use obsr_db::yocto::projects::install_role;
    use obsr_db::yocto::rebuilds::{pending_rebuilds, request_rebuild};
    use obsr_model::events::{
        AbortMode, BuildFinishedV1, Event, EventPayload, LayerSyncedV1, ProjectChange,
        ProjectChangedV1, RepoAbortJob, RepoAbortV1, RepoAbortV2, RepoAbortV3, RepoAbortV4,
        RepoRebuildV1, RepoScanV1, RepoWipeV1, SccPolicyChangedV1, SccRunStoppedV1, SccSlotOutcome,
        SccSlotSettledV1, SourceChange, SourceChangedV1, SourceServiceChangedV1,
        YoctoConfigChangedV1, YoctoPlanRequestedV1,
    };
    use obsr_model::scc::{Generation, PolicyRevision, RunState};
    use obsr_model::service::{ServiceMark, ServiceRunId};
    use obsr_model::types::{
        Attempt, BuildOutcome, FlagKind, FlagState, JobId, MultibuildName, PackageCode,
        PackageName, ProjectName, Prp, RepoName, RepoStateCode, Rev,
    };
    use obsr_model::yocto::YoctoRole;
    use obsr_solv::Pool;
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardId,
        ShardKind, ShardRouter, StorageClient, v1::OBSR_FULL_GENERATION,
    };
    use serde_json::json;
    use sqlx::{PgConnection, PgPool, PgTransaction};
    use time::OffsetDateTime;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    use super::{
        apply, clear_exhaustion, consumer, process_batch, process_scc_batch, process_service_batch,
        process_yocto_batch, scc_consumer, service_consumer, yocto_consumer,
    };
    use crate::checker::Checker;
    use crate::core::lookat::{Lookat, Priority};
    use crate::runtime::fixtures::{Fixture, SRCMD5, empty_storage};
    use crate::state::{ArchState, scc_operator_event};
    use crate::status::BuildAverage;

    #[tokio::test]
    async fn scc_events_only_wake_owner_and_do_not_replay_an_acknowledged_stop() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let id = fixture.target.repository_id;
        let mut tx = pool.begin().await?;
        let dependent: i64 = sqlx::query_scalar(
            "WITH project AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Dependent', p.src_shard_id, p.repo_shard_id
                 FROM projects p JOIN repositories r ON r.project_id = p.id WHERE r.id = $1
                 RETURNING id
             ), repository AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM project RETURNING id
             )
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, $2, 0 FROM repository RETURNING repository_id",
        )
        .bind(id)
        .bind(fixture.epoch.arch.as_str())
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
             VALUES ($1, 'path', 0, $2)",
        )
        .bind(dependent)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let project_id = state.targets[&id].project_id;
        let project = state.targets[&id].project.clone();
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = scc_consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let mut average = BuildAverage::default();
        let wrong_arch = "aarch64".parse()?;
        // The consumer uses the stable project ID, not a potentially reused name.
        let stale = SccPolicyChangedV1::new(project_id + 50, project.clone(), PolicyRevision(1));
        let current = SccPolicyChangedV1::new(project_id, project, PolicyRevision(2));

        // Deliver separately so a wrongly routed event cannot be hidden by coalescing.
        let assert_queue = |queue: &mut Lookat, wakes: bool| {
            assert_eq!(queue.pop(0), wakes.then_some(id));
            assert_eq!(queue.pop(0), None);
        };
        for (arch, wakes) in [(&wrong_arch, false), (&fixture.epoch.arch, true)] {
            let event = SccSlotSettledV1::new(
                id,
                arch.clone(),
                Generation(1),
                JobId::new(1),
                Attempt::new(1),
                SccSlotOutcome::Succeeded,
            );
            append_event(pool, &consumer, &event).await?;
            process_scc_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_queue(&mut queue, wakes);
        }
        for (event, wakes) in [(stale, false), (current, true)] {
            append_event(pool, &consumer, &event).await?;
            process_scc_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_queue(&mut queue, wakes);
        }
        let stop = SccRunStoppedV1::new(
            id,
            fixture.epoch.arch.clone(),
            Generation(1),
            9,
            2,
            RunState::Held,
        );
        append_event(pool, &consumer, &stop).await?;
        process_scc_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut average,
        )
        .await?;
        assert_queue(&mut queue, true);
        process_scc_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut average,
        )
        .await?;
        assert_queue(&mut queue, false);
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn yocto_plan_requests_wake_only_matching_composition_targets() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        for kind in [DbShardKind::Src, DbShardKind::Repo] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: "https://shard.test",
                        external_url: "https://shard.test",
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        for (name, role, repositories) in [
            (
                "Composition",
                YoctoRole::Composition,
                &["standard", "other"][..],
            ),
            ("Unrelated", YoctoRole::Composition, &["standard"][..]),
            ("Layer", YoctoRole::Layer, &["standard"][..]),
            ("BitBake", YoctoRole::Bitbake, &["standard"][..]),
        ] {
            let project = PgProjects.create(&mut tx, &name.parse()?).await?;
            let mut meta = ProjectMetaSpec::default();
            for repository in repositories {
                meta.children.repositories.push(RepositorySpec {
                    name: repository.parse()?,
                    rebuild: None,
                    block: None,
                    linked_build: None,
                    paths: Vec::new(),
                    architectures: vec![fixture.epoch.arch.clone(), "aarch64".parse()?],
                });
            }
            PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
            install_role(&mut tx, project.id, role).await?;
        }
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let composition = "Composition".parse()?;
        let standard = state
            .repositories(&composition, Some(&"standard".parse()?))
            .next()
            .context("standard composition repository")?;
        let other = state
            .repositories(&composition, Some(&"other".parse()?))
            .next()
            .context("other composition repository")?;
        for id in [standard, other] {
            plans::request(&mut tx, &state.targets[&id].target).await?;
        }
        tx.commit().await?;

        let consumer = yocto_consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        for (project, repo, arch, expected) in [
            (
                "Composition",
                Some("standard"),
                Some("x86_64"),
                &[standard][..],
            ),
            ("Composition", Some("other"), None, &[other][..]),
            ("Composition", None, Some("x86_64"), &[standard, other][..]),
            ("Composition", None, None, &[standard, other][..]),
            ("Composition", None, Some("aarch64"), &[][..]),
            ("Composition", Some("missing"), None, &[][..]),
            ("Project", Some("standard"), None, &[][..]),
            ("Layer", None, None, &[][..]),
            ("BitBake", None, None, &[][..]),
        ] {
            let mut event = YoctoPlanRequestedV1::new(project.parse()?);
            event.repository = repo.map(str::parse).transpose()?;
            event.arch = arch.map(str::parse).transpose()?;
            append_event(pool, &consumer, &event).await?;
            process_yocto_batch(&consumer, &fixture.epoch, &state, &mut queue).await?;
            let mut actual = Vec::new();
            while let Some(id) = queue.pop(0) {
                actual.push(id);
            }
            actual.sort_unstable();
            let mut expected = expected.to_vec();
            expected.sort_unstable();
            assert_eq!(actual, expected, "{event:?}");
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn yocto_plan_request_survives_consumer_upgrade_and_replay_is_wake_only() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let arch = &fixture.epoch.arch;
        let target = &fixture.target;
        let old_kinds = [LayerSyncedV1::TYPE, YoctoConfigChangedV1::TYPE].map(str::to_owned);
        let old = EventConsumer::register(
            pool,
            &format!("scheduler:{arch}:yocto:v1"),
            Some(&old_kinds),
        )
        .await?;

        let mut tx = pool.begin().await?;
        let project_id = sqlx::query_scalar("SELECT id FROM projects WHERE name = 'Project'")
            .fetch_one(&mut *tx)
            .await?;
        install_role(&mut tx, project_id, YoctoRole::Composition).await?;
        let unit = "core-image-minimal".parse::<MultibuildName>()?;
        let installed_generation =
            request_rebuild(&mut tx, &fixture.epoch, target, std::slice::from_ref(&unit)).await?;
        let plan_id: i64 = sqlx::query_scalar(
            "WITH context AS (
                 INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
                 VALUES ($1, $2, repeat('a', 64), '{}') RETURNING id
             ), task AS (
                 INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                                          max_attempts, attempt, generation, settled_at)
                 SELECT 'plan', id, $1, $2, 'succeeded', 1, 1, $3, 0 FROM context
                 RETURNING id, context_id
             ), plan AS (
                 INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                                          settled_at, task_id, blob_sha256)
                 SELECT context_id, $1, $2, $4, $3, 0, id, repeat('b', 64) FROM task
                 RETURNING id
             )
             UPDATE yocto_targets SET current_plan_id = plan.id FROM plan
             WHERE repository_id = $1 AND arch = $2 RETURNING plan.id",
        )
        .bind(target.repository_id)
        .bind(arch.as_str())
        .bind(installed_generation)
        .bind(fixture.epoch.epoch)
        .fetch_one(&mut *tx)
        .await?;
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &fixture.epoch,
                target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Finished,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::from([(
                            unit,
                            PackageStatus {
                                code: PackageCode::Succeeded,
                                details: None,
                            },
                        )]),
                    },
                    lastcheck: Some(json!({"yocto_plan_id": plan_id})),
                },
            )
            .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, arch).await?;
        let generation = plans::request(&mut tx, target).await?;
        let mut request = YoctoPlanRequestedV1::new("Project".parse()?);
        request.repository = Some("standard".parse()?);
        request.arch = Some(arch.clone());
        append_payload(&mut tx, &request).await?;
        append_payload(&mut tx, &request).await?;
        // A retained marker after both requests proves that v1 passed them.
        let marker = append_payload(
            &mut tx,
            &LayerSyncedV1::new(
                "UnrelatedLayer".parse()?,
                "0123456789abcdef0123456789abcdef01234567".parse()?,
                1,
            ),
        )
        .await?;
        tx.commit().await?;

        let mut conn = pool.acquire().await?;
        let planning = plans::state(&mut conn, target)
            .await?
            .context("planning state")?;
        assert_eq!(planning.requested_generation, generation);
        assert_eq!(planning.current_plan_id, Some(plan_id));
        let prpa = PgPrpaState
            .load(&mut conn, target)
            .await?
            .context("PRPA state")?;
        let rebuilds = pending_rebuilds(&mut conn, target).await?;
        drop(conn);

        wait_for_event(&old, marker).await?;
        let mut queue = Lookat::default();
        process_yocto_batch(&old, &fixture.epoch, &state, &mut queue).await?;
        assert_eq!(queue.pop(0), None);

        let consumer = yocto_consumer(pool, arch).await?;
        for replay in [false, true] {
            if replay {
                append_event(pool, &consumer, &request).await?;
            }
            process_yocto_batch(&consumer, &fixture.epoch, &state, &mut queue).await?;
            assert_eq!(queue.pop(0), Some(target.repository_id));
            assert_eq!(queue.pop(0), None);

            let mut conn = pool.acquire().await?;
            assert_eq!(plans::state(&mut conn, target).await?, Some(planning));
            assert_eq!(
                PgPrpaState.load(&mut conn, target).await?.as_ref(),
                Some(&prpa)
            );
            assert_eq!(pending_rebuilds(&mut conn, target).await?, rebuilds);
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn yocto_events_wake_current_referrers_without_dirtying() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        for kind in [DbShardKind::Src, DbShardKind::Repo] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: "https://shard.test",
                        external_url: "https://shard.test",
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        let repo: RepoName = "standard".parse()?;
        let composition: ProjectName = "Composition".parse()?;
        let mut composition_revision = 0;
        for (name, path) in [
            ("Direct", Some((RepositoryPathKind::Path, "Project"))),
            ("Indirect", Some((RepositoryPathKind::Path, "Direct"))),
            ("Host", Some((RepositoryPathKind::HostSystem, "Project"))),
            ("Composition", None),
        ] {
            let project = PgProjects.create(&mut tx, &name.parse()?).await?;
            let mut meta = ProjectMetaSpec::default();
            meta.children.repositories.push(RepositorySpec {
                name: repo.clone(),
                rebuild: None,
                block: None,
                linked_build: None,
                paths: match path {
                    Some((kind, source)) => vec![RepositoryPathSpec {
                        kind,
                        target: Prp::new(source.parse()?, repo.clone()),
                    }],
                    None => Vec::new(),
                },
                architectures: vec![fixture.epoch.arch.clone()],
            });
            PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
            if project.name == composition {
                install_role(&mut tx, project.id, YoctoRole::Composition).await?;
                for bitbake in ["Project", "BitBake"] {
                    let yaml = format!(
                        "version: 1\nrelease: kirkstone\nbitbake: {{ project: {bitbake} }}\n\
                         distro: poky\nrepositories: {{ standard: {{ machine: raspberrypi5 }} }}\n\
                         targets: [core-image-minimal]\n"
                    );
                    composition_revision = config::commit(
                        &mut tx,
                        project.id,
                        NewYoctoConfig {
                            content: &yaml,
                            user_login: &"alice".parse()?,
                            comment: None,
                        },
                    )
                    .await?
                    .rev;
                }
            }
        }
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
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        for target in state.targets.values() {
            PgPrpaState
                .store_if_changed(&mut tx, &fixture.epoch, &target.target, &clean)
                .await?;
        }
        tx.commit().await?;

        let consumer = yocto_consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let composition_id = state
            .repositories(&composition, None)
            .next()
            .context("composition repository")?;
        let direct_id = state
            .repositories(&"Direct".parse()?, None)
            .next()
            .context("directly referring repository")?;
        append_event(
            pool,
            &consumer,
            &YoctoConfigChangedV1::new(composition, composition_revision),
        )
        .await?;
        process_yocto_batch(&consumer, &fixture.epoch, &state, &mut queue).await?;
        assert_eq!(queue.pop(0), Some(composition_id));
        assert_eq!(queue.pop(0), None);

        let commit = "0123456789abcdef0123456789abcdef01234567";
        for (source, expected) in [("Project", direct_id), ("BitBake", composition_id)] {
            append_event(
                pool,
                &consumer,
                &LayerSyncedV1::new(source.parse()?, commit.parse()?, 1),
            )
            .await?;
            process_yocto_batch(&consumer, &fixture.epoch, &state, &mut queue).await?;
            assert_eq!(queue.pop(0), Some(expected));
            assert_eq!(queue.pop(0), None);
        }

        let mut conn = pool.acquire().await?;
        for id in [direct_id, composition_id] {
            let stored = PgPrpaState
                .load(&mut conn, &state.targets[&id].target)
                .await?
                .context("persisted state for woken repository")?;
            assert_eq!(stored.content, clean);
        }
        drop(conn);
        drop(fixture);
        test.close().await;
        Ok(())
    }

    async fn cross_arch_aggregate(
        tx: &mut PgTransaction<'_>,
        fixture: &Fixture,
    ) -> Result<(i64, Target)> {
        use obsr_db::build::aggregate::{
            AggregateInput, AggregateOptions, AggregateSelector, PgAggregateInputs,
        };

        let project: i64 = sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1")
            .bind(fixture.target.repository_id)
            .fetch_one(&mut **tx)
            .await?;
        let upstream = Target {
            repository_id: sqlx::query_scalar(
                "WITH repo AS (
                     INSERT INTO repositories (project_id, name) VALUES ($1, 'upstream') RETURNING id
                 )
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, 'aarch64', 0 FROM repo RETURNING repository_id",
            )
            .bind(project)
            .fetch_one(&mut **tx)
            .await?,
            arch: "aarch64".parse()?,
        };
        let package = PgPackages.create(tx, project, &"bundle".parse()?).await?;
        let source = SRCMD5.parse()?;
        PgSources.put_tree(tx, package.id, &source, &[]).await?;
        let revision = PgSources
            .insert_revision(
                tx,
                package.id,
                NewRevision {
                    rev: Rev::new(1),
                    vrev: None,
                    srcmd5: &source,
                    version: None,
                    user_login: &"tester".parse()?,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?;
        PgAggregateInputs
            .replace(
                tx,
                &fixture.epoch,
                revision.id,
                &fixture.target,
                &[AggregateInput {
                    source: upstream.clone(),
                    selector: AggregateSelector::Package("provider:tools".parse()?),
                    binaries: Vec::new(),
                    options: AggregateOptions::default(),
                }],
            )
            .await?;
        Ok((project, upstream))
    }

    #[tokio::test]
    async fn completion_wakes_an_exact_aggregate_dependent_on_another_architecture() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        cross_arch_aggregate(&mut tx, &fixture).await?;
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Blocked,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::new(),
                    },
                    lastcheck: None,
                },
            )
            .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let mut average = BuildAverage::default();
        for (package, expected) in [
            ("provider", None),
            ("provider:tools", Some(fixture.target.repository_id)),
        ] {
            let completion = BuildFinishedV1::new(
                "Project/upstream/aarch64".parse()?,
                package.parse()?,
                JobId::new(1),
                Attempt::new(1),
                BuildOutcome::Succeeded,
            );
            append_event(pool, &consumer, &completion).await?;
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_eq!(queue.pop(0), expected);
            assert_eq!(
                state
                    .state(fixture.target.repository_id)
                    .context("persisted state")?
                    .dirty,
                expected.is_some()
            );
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn ancestor_project_event_dirties_key_inheritors_but_not_a_name_prefix() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let child: i64 = sqlx::query_scalar(
            "WITH child AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT 'Parent:Child', src_shard_id, repo_shard_id FROM projects
                 WHERE name = 'Project' RETURNING id
             ), repo AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM child RETURNING id
             )
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, 'x86_64', 0 FROM repo RETURNING repository_id",
        )
        .fetch_one(&mut *tx)
        .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        for target in state.targets.values() {
            PgPrpaState
                .store_if_changed(
                    &mut tx,
                    &fixture.epoch,
                    &target.target,
                    &PrpaStateUpdate {
                        state: RepoStateCode::Finished,
                        details: None,
                        dirty: false,
                        packstatus: PackStatusSnapshot {
                            format: 1,
                            packages: BTreeMap::new(),
                        },
                        lastcheck: None,
                    },
                )
                .await?;
        }
        tx.commit().await?;
        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        // "Pro" is not an ancestor of the fixture's "Project".
        for parent in ["Parent", "Pro"] {
            append_event(
                pool,
                &consumer,
                &ProjectChangedV1::new(parent.parse()?, ProjectChange::Deleted),
            )
            .await?;
        }
        let mut queue = Lookat::default();
        process_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut BuildAverage::default(),
        )
        .await?;
        let mut conn = pool.acquire().await?;
        for (id, target) in &state.targets {
            let stored = PgPrpaState
                .load(&mut conn, &target.target)
                .await?
                .context("persisted state for target")?;
            assert_eq!(stored.content.dirty, *id == child, "{}", target.project);
        }
        assert_eq!(queue.pop(0), Some(child));
        assert_eq!(queue.pop(0), None);
        drop(conn);
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn check_meta_events_keep_queued_jobs_and_their_inputs() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let arch = &fixture.epoch.arch;
        let mut state = ArchState::default();
        let mut tx = pool.begin().await?;
        let job = fixture.job(&mut tx, "pkg").await;
        let lastcheck = json!({
            "queued_inputs": { "pkg": {"job_id": job, "fingerprint": "v1:01"} }
        });
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Building,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::from([(
                            "pkg".parse()?,
                            PackageStatus {
                                code: PackageCode::Scheduled,
                                details: None,
                            },
                        )]),
                    },
                    lastcheck: Some(lastcheck.clone()),
                },
            )
            .await?;
        state.reload(&mut tx, arch).await?;
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, arch).await?;
        let mut queue = Lookat::default();
        let project = &state.targets[&fixture.target.repository_id];
        let project_id = project.project_id;
        let project_name = project.project.clone();
        for state_to_set in [FlagState::Disable, FlagState::Enable] {
            let mut tx = pool.begin().await?;
            let mut meta = PgProjects.load_meta(&mut tx, project_id).await?;
            meta.children.flags = vec![FlagSpec {
                kind: FlagKind::Check,
                state: state_to_set,
                repository: None,
                arch: None,
            }];
            PgProjects.replace_meta(&mut tx, project_id, &meta).await?;
            let event_id = append_payload(
                &mut tx,
                &ProjectChangedV1::new(project_name.clone(), ProjectChange::Meta),
            )
            .await?;
            tx.commit().await?;
            wait_for_event(&consumer, event_id).await?;
            while process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut BuildAverage::default(),
            )
            .await?
            {}
            assert_eq!(queue.pop(0), Some(fixture.target.repository_id));
            let mut conn = pool.acquire().await?;
            let stored = PgPrpaState
                .load(&mut conn, &fixture.target)
                .await?
                .context("target checkpoint")?;
            assert_eq!(stored.content.lastcheck.as_ref(), Some(&lastcheck));
            let inputs = PgBuildJobs
                .dispatch_inputs(&mut conn, job)
                .await?
                .context("queued build inputs")?;
            assert_eq!(inputs.state, BuildJobState::Scheduled);
            assert_eq!(inputs.job.attempt.get(), 0);
            let payload: obsr_model::xml::BuildInfo = obsr_model::xml::from_str(&inputs.buildinfo)?;
            assert_eq!(payload.check, None, "legacy queued job keeps its snapshot");
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    async fn append_finish(conn: &mut PgConnection, job: i64, attempt: u32) -> Result<i64> {
        let event = BuildFinishedV1::new(
            "Project/standard/x86_64".parse()?,
            "pkg".parse()?,
            JobId::new(job),
            Attempt::new(attempt),
            BuildOutcome::Succeeded,
        );
        Ok(append(
            conn,
            &NewEvent {
                kind: BuildFinishedV1::TYPE,
                version: i16::try_from(BuildFinishedV1::VERSION)?,
                payload: &serde_json::to_value(event)?,
            },
        )
        .await?)
    }

    #[tokio::test]
    async fn build_average_counts_only_matching_committed_completions() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut state = ArchState::default();
        let mut queue = Lookat::default();
        let mut average = BuildAverage::default();

        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO build_job_history
                (project_name, repository_name, arch, package_name, job_id, attempt,
                 srcmd5, versrel, bcnt, ready_at, finished_at, code)
             VALUES
                ('Project', 'standard', 'x86_64', 'pkg', 11, 2, $1, '1-1', 1,
                 now() - interval '700 seconds', now() - interval '1 second', 'succeeded'),
                ('Project', 'standard', 'x86_64', 'pkg', 12, 2, $1, '1-1', 1,
                 now() - interval '600.75 seconds', now(), 'succeeded')",
        )
        .bind(SRCMD5)
        .execute(&mut *tx)
        .await?;
        append_finish(&mut tx, 11, 2).await?;
        let event_id = append_finish(&mut tx, 12, 1).await?;
        tx.commit().await?;
        wait_for_event(&consumer, event_id).await?;

        process_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut average,
        )
        .await?;
        assert!(
            (average.value() - 1200.0).abs() < 1e-9,
            "ignored nonmatching history"
        );

        // Fail the outer commit after event handling and cursor advancement.
        sqlx::query(
            "CREATE FUNCTION reject_scheduler_ack() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'reject scheduler acknowledgement'; END;
             $$",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "CREATE CONSTRAINT TRIGGER reject_scheduler_ack
             AFTER UPDATE ON event_consumers DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION reject_scheduler_ack()",
        )
        .execute(pool)
        .await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO build_job_history
                (project_name, repository_name, arch, package_name, job_id, attempt,
                 srcmd5, versrel, bcnt, ready_at, finished_at, code)
             VALUES ('Project', 'standard', 'x86_64', 'pkg', 13, 1, $1, '1-1', 1,
                     now() - interval '600.75 seconds', now(), 'succeeded')",
        )
        .bind(SRCMD5)
        .execute(&mut *tx)
        .await?;
        let event_id = append_finish(&mut tx, 13, 1).await?;
        tx.commit().await?;
        wait_for_event(&consumer, event_id).await?;
        let error = process_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut average,
        )
        .await
        .expect_err("the deferred trigger must roll back the batch");
        assert!(format!("{error:#}").contains("reject scheduler acknowledgement"));
        assert!(
            (average.value() - 1200.0).abs() < 1e-9,
            "ignored rolled-back samples"
        );

        sqlx::query("DROP TRIGGER reject_scheduler_ack ON event_consumers")
            .execute(pool)
            .await?;
        for _ in 0..2 {
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert!(
                (average.value() - 1140.0).abs() < 1e-9,
                "counted the retried sample once"
            );
        }

        drop(fixture);
        test.close().await;
        Ok(())
    }

    async fn append_event<E: EventPayload>(
        pool: &PgPool,
        consumer: &EventConsumer,
        event: &E,
    ) -> Result<()> {
        let mut conn = pool.acquire().await?;
        let id = append_payload(&mut conn, event).await?;
        drop(conn);
        wait_for_event(consumer, id).await
    }

    async fn append_payload<E: EventPayload>(conn: &mut PgConnection, event: &E) -> Result<i64> {
        let payload = serde_json::to_value(event)?;
        Ok(append(
            conn,
            &NewEvent {
                kind: E::TYPE,
                version: i16::try_from(E::VERSION)?,
                payload: &payload,
            },
        )
        .await?)
    }

    async fn wait_for_event(consumer: &EventConsumer, id: i64) -> Result<()> {
        // Other test databases can hold back the cluster-wide snapshot xmin.
        // Leave the visible batch unacknowledged for process_batch.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let batch = consumer.begin(super::BATCH_SIZE).await?;
                if batch.events().iter().any(|record| record.id == id) {
                    return Ok(());
                }
                drop(batch);
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("scheduler event did not become visible")?
    }

    fn mock_storage(server: &MockServer, dir: &Path) -> Result<StorageClient> {
        struct Catalog([ShardEndpoint; 2]);

        impl ShardCatalog for Catalog {
            fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
                Box::pin(async { Ok(self.0.to_vec()) })
            }

            fn placement<'a>(
                &'a self,
                _: &'a ProjectName,
            ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
                Box::pin(async {
                    Ok(Some(ProjectPlacement {
                        src: self.0[0].id,
                        repo: self.0[1].id,
                    }))
                })
            }
        }

        let url: reqwest::Url = server.uri().parse()?;
        let endpoints =
            [(1, ShardKind::Source), (2, ShardKind::Repository)].map(|(id, kind)| ShardEndpoint {
                id: ShardId(id),
                kind,
                name: "main".into(),
                internal_url: url.clone(),
                external_url: url.clone(),
            });
        let token = dir.join("token");
        fs::write(&token, "test-token\n")?;
        Ok(StorageClient::new(
            ShardRouter::new(Arc::new(Catalog(endpoints))),
            ServiceToken::new(token),
        )?)
    }

    #[tokio::test]
    async fn service_change_and_deletion_recheck_links_to_an_empty_package() -> Result<()> {
        const EMPTY: &str = "d41d8cd98f00b204e9800998ecf8427e";
        const EXPANDED: &str = "cccccccccccccccccccccccccccccccc";
        const LINK: &str = r#"<link project="P" package="missing"/>"#;
        const ERROR: &str = "P/missing: package 'missing' does not exist";

        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE name = 'Project'")
            .fetch_one(&mut *tx)
            .await?;
        let target_project_id = sqlx::query_scalar(
            "INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'P', src_shard_id, repo_shard_id FROM projects WHERE id = $1 RETURNING id",
        )
        .bind(project_id)
        .fetch_one(&mut *tx)
        .await?;
        let target_name: PackageName = "missing".parse()?;
        let target = PgPackages
            .create(&mut tx, target_project_id, &target_name)
            .await?;
        let linked = PgPackages
            .create(&mut tx, project_id, &"link".parse()?)
            .await?;
        sqlx::query(
            "INSERT INTO project_config_revisions (project_id, rev, content, md5, user_login)
             VALUES ($1, 1, 'Type: spec', md5('Type: spec'), 'tester')",
        )
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
        let md5 = format!(
            "{:032x}",
            u128::from_be_bytes(Md5::digest(LINK.as_bytes()).into())
        );
        let srcmd5 = SRCMD5.parse()?;
        PgSources
            .put_tree(
                &mut tx,
                linked.id,
                &srcmd5,
                &[TreeEntry::File {
                    name: "_link".parse()?,
                    md5: md5.parse()?,
                    sha256: "0".repeat(64).parse()?,
                    size: LINK.len().try_into()?,
                }],
            )
            .await?;
        PgSources
            .insert_revision(
                &mut tx,
                linked.id,
                NewRevision {
                    rev: Rev::new(1),
                    vrev: None,
                    srcmd5: &srcmd5,
                    version: None,
                    user_login: &"tester".parse()?,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?;
        PgSources
            .put_tree(
                &mut tx,
                linked.id,
                &EXPANDED.parse()?,
                &[
                    TreeEntry::Pseudo {
                        kind: PseudoEntry::Link,
                        md5: EMPTY.parse()?,
                    },
                    TreeEntry::Pseudo {
                        kind: PseudoEntry::Local,
                        md5: SRCMD5.parse()?,
                    },
                ],
            )
            .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let server = MockServer::start().await;
        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            mock_storage(&server, temp.path())?,
            temp.path().join("cache"),
        );
        let mut solv = Pool::new();
        let repo = solv.repo_from_data("Project", &[])?;
        Mock::given(path("/v1/repo/Project/standard/x86_64/_full.solv"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(OBSR_FULL_GENERATION, "0")
                    .set_body_bytes(solv.solv_bytes(repo)?),
            )
            .mount(&server)
            .await;
        let route = "/v1/package/Project/link/expand";
        let existing = Mock::given(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": EXPANDED, "verifymd5": EMPTY,
                "hops": [{"project": "P", "package": "missing", "srcmd5": EMPTY, "missingok": false}],
            })))
            .mount_as_scoped(&server)
            .await;
        let id = fixture.target.repository_id;
        let package: MultibuildName = "link".parse()?;
        let initial = checker
            .check(&fixture.epoch, id, &state.targets, state.states())
            .await?;
        let status = &initial.state.packstatus.packages[&package];
        assert_eq!(status.code, PackageCode::Broken);
        assert_eq!(status.details.as_deref(), Some("no recipe file"));
        state.set_state(id, initial.state);
        state.replace_links(id, initial.links, initial.link_projects);
        drop(existing);

        let services = service_consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let service_update = SourceServiceChangedV1::new(
            "P".parse()?,
            target_name.clone(),
            Rev::new(1),
            ServiceRunId::new(1)?,
            ServiceMark(EMPTY.parse()?),
        );
        append_event(pool, &services, &service_update).await?;
        process_service_batch(
            &services,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut BuildAverage::default(),
        )
        .await?;
        assert_eq!(
            queue.pop(0),
            Some(id),
            "service change must requeue its source link"
        );
        assert!(state.state(id).expect("requeued source link state").dirty);
        let pending = Mock::given(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": SRCMD5,
                "hops": [{"project": "P", "package": "missing", "srcmd5": EMPTY, "missingok": false}],
                "service": { "project": "P", "package": "missing", "mark": EMPTY, "state": "pending" }
            })))
            .mount_as_scoped(&server)
            .await;
        let checking = checker
            .check(&fixture.epoch, id, &state.targets, state.states())
            .await?;
        let status = &checking.state.packstatus.packages[&package];
        assert_eq!(
            status.code,
            PackageCode::Blocked,
            "service events invalidate cached link resolutions"
        );
        state.set_state(id, checking.state);
        state.replace_links(id, checking.links, checking.link_projects);
        drop(pending);

        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut tx = pool.begin().await?;
        PgPackages.soft_delete(&mut tx, target.id).await?;
        tx.commit().await?;
        let event = SourceChangedV1::new("P".parse()?, target_name, SourceChange::Deleted);
        append_event(pool, &consumer, &event).await?;
        process_batch(
            &consumer,
            &fixture.epoch,
            &mut state,
            &mut queue,
            &checker,
            &mut BuildAverage::default(),
        )
        .await?;
        let requeued = queue
            .pop(0)
            .context("target deletion must requeue its source link")?;
        assert_eq!(requeued, id);

        Mock::given(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": SRCMD5, "hops": [], "error": ERROR,
            })))
            .mount(&server)
            .await;
        Mock::given(path(format!("/v1/src/Project/link/{md5}/_link")))
            .respond_with(ResponseTemplate::new(200).set_body_string(LINK))
            .mount(&server)
            .await;
        let checked = checker
            .check(&fixture.epoch, requeued, &state.targets, state.states())
            .await?;
        let status = &checked.state.packstatus.packages[&package];
        assert_eq!(status.code, PackageCode::Broken);
        assert_eq!(status.details.as_deref(), Some(ERROR));
        drop(fixture);
        test.close().await;
        Ok(())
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
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let mut average = BuildAverage::default();
        let id = fixture.target.repository_id;
        for (arch, matching) in [("aarch64", false), ("x86_64", true)] {
            let event = RepoScanV1::new(format!("Project/standard/{arch}").parse()?);
            append_event(pool, &consumer, &event).await?;
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_eq!(state.state(id).expect("target state").dirty, matching);
            assert!(
                !state
                    .state(dependent.repository_id)
                    .expect("dependent state")
                    .dirty
            );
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
    async fn abort_v1_and_v2_kill_only_the_selected_package() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let v1_job = fixture.job(&mut tx, "selected-v1").await;
        let v2_job = fixture.job(&mut tx, "selected-v2").await;
        let unaffected = fixture.job(&mut tx, "unaffected").await;

        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let mut v1 = RepoAbortV1::new("Project".parse()?);
        v1.package = Some("selected-v1".parse()?);
        let mut v2 = RepoAbortV2::new("Project".parse()?, AbortMode::Kill);
        v2.package = Some("selected-v2".parse()?);
        let mut queue = Lookat::default();
        for (event, selected, not_selected) in [
            (Event::RepoAbortV1(v1), v1_job, v2_job),
            (Event::RepoAbortV2(v2), v2_job, unaffected),
        ] {
            apply(
                (event, OffsetDateTime::UNIX_EPOCH, 1),
                &fixture.epoch,
                &mut state,
                &mut queue,
                &mut BTreeSet::new(),
                &mut tx,
            )
            .await?;
            let cancelled = PgBuildJobs
                .locate(&mut tx, selected)
                .await?
                .context("locate selected job")?;
            assert_eq!(cancelled.state, BuildJobState::Cancelled);
            assert_eq!(cancelled.cancel_mode, Some(CancelMode::Kill));
            let remaining = PgBuildJobs
                .locate(&mut tx, not_selected)
                .await?
                .context("locate unselected job")?;
            assert_eq!(remaining.state, BuildJobState::Scheduled);
            assert_eq!(queue.pop(0), Some(fixture.target.repository_id));
        }
        tx.commit().await?;
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn abort_v3_cancels_only_accepted_jobs_at_the_accepted_target() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let mut tx = test.db().pool().begin().await?;
        let old = fixture.job(&mut tx, "replaced").await;
        PgBuildJobs
            .cancel(
                &mut tx,
                &fixture.epoch,
                JobAttempt {
                    id: old,
                    attempt: Attempt::new(0),
                },
                CancelMode::Kill,
            )
            .await?;
        let replacement = fixture.job(&mut tx, "replaced").await;
        let selected = fixture.job(&mut tx, "selected").await;

        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let id = fixture.target.repository_id;
        let mut queue = Lookat::default();
        for (repository_id, mode, job_id, package, wakes) in [
            (id + 1, AbortMode::Kill, selected, "selected", false),
            (id, AbortMode::Restart, selected, "selected", false),
            (id, AbortMode::Kill, old, "replaced", false),
            (id, AbortMode::Kill, selected, "selected", true),
        ] {
            let event = RepoAbortV3::new(
                "Project/standard/x86_64".parse()?,
                repository_id,
                mode,
                vec![RepoAbortJob {
                    package: package.parse()?,
                    job_id,
                }],
            );
            apply(
                (Event::RepoAbortV3(event), OffsetDateTime::UNIX_EPOCH, 1),
                &fixture.epoch,
                &mut state,
                &mut queue,
                &mut BTreeSet::new(),
                &mut tx,
            )
            .await?;
            assert_eq!(queue.pop(0), wakes.then_some(id));
            let job = PgBuildJobs
                .locate(&mut tx, selected)
                .await?
                .context("selected job")?;
            assert_eq!(
                job.state,
                if wakes {
                    BuildJobState::Cancelled
                } else {
                    BuildJobState::Scheduled
                }
            );
            assert_eq!(job.cancel_mode, wakes.then_some(CancelMode::Kill));
        }
        let job = PgBuildJobs
            .locate(&mut tx, replacement)
            .await?
            .context("replacement job")?;
        assert_eq!(job.state, BuildJobState::Scheduled);
        assert_eq!(job.cancel_mode, None);
        tx.commit().await?;
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn abort_v4_wakes_only_the_matching_target_and_requests_kill() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let job_id = fixture.job(&mut tx, "running:flavor").await;
        tx.commit().await?;
        let lease = claim_running_job(&test, &fixture, job_id).await?;
        let mut state = ArchState::default();
        state
            .reload(&mut *pool.acquire().await?, &fixture.epoch.arch)
            .await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut average = BuildAverage::default();
        let mut queue = Lookat::default();
        let id = fixture.target.repository_id;
        for (target, repository_id, package, wakes) in [
            ("Project/standard/aarch64", id, "running:flavor", false),
            ("Project/standard/x86_64", id + 1, "running:flavor", false),
            ("Other/standard/x86_64", id, "running:flavor", false),
            ("Project/other/x86_64", id, "running:flavor", false),
            ("Project/standard/x86_64", id, "running", false),
            ("Project/standard/x86_64", id, "running:flavor", true),
        ] {
            let event = RepoAbortV4::new(
                target.parse()?,
                repository_id,
                package.parse()?,
                job_id,
                lease.job.attempt,
            );
            append_event(pool, &consumer, &event).await?;
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_eq!(queue.len(Priority::Med), usize::from(wakes), "{event:?}");
            assert_eq!(queue.pop(0), wakes.then_some(id), "{event:?}");
            assert_eq!(queue.pop(0), None, "{event:?}");
            let job = PgBuildJobs
                .locate(&mut *pool.acquire().await?, job_id)
                .await?
                .context("locate selected job")?;
            assert_eq!(job.job, lease.job, "{event:?}");
            assert_eq!(job.state, BuildJobState::Building, "{event:?}");
            assert_eq!(
                job.cancel_mode,
                wakes.then_some(CancelMode::Kill),
                "{event:?}"
            );
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn abort_v4_ignores_requeued_finished_and_replaced_attempts() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let job_id = fixture.job(&mut tx, "running").await;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let first = claim_running_job(&test, &fixture, job_id).await?;
        let event = |job: JobAttempt| -> Result<_> {
            Ok(RepoAbortV4::new(
                "Project/standard/x86_64".parse()?,
                fixture.target.repository_id,
                "running".parse()?,
                job.id,
                job.attempt,
            ))
        };
        let first_event = event(first.job)?;
        let mut tx = pool.begin().await?;
        PgBuildJobs.release(&mut tx, first).await?;
        assert_stale_abort_v4(
            first_event.clone(),
            first.job,
            BuildJobState::Scheduled,
            &fixture,
            &mut state,
            &mut tx,
        )
        .await?;
        tx.commit().await?;

        let second = claim_running_job(&test, &fixture, job_id).await?;
        let mut tx = pool.begin().await?;
        assert_stale_abort_v4(
            first_event.clone(),
            second.job,
            BuildJobState::Building,
            &fixture,
            &mut state,
            &mut tx,
        )
        .await?;
        assert_eq!(
            PgBuildJobs
                .commit_result(&mut tx, second, &BuildOutcome::GenBuildReqs, &[])
                .await?,
            CommitStatus::Accepted
        );
        assert_stale_abort_v4(
            event(second.job)?,
            second.job,
            BuildJobState::Finished,
            &fixture,
            &mut state,
            &mut tx,
        )
        .await?;
        let replacement_id = fixture.job(&mut tx, "running").await;
        tx.commit().await?;

        let replacement = claim_running_job(&test, &fixture, replacement_id).await?;
        let mut tx = pool.begin().await?;
        assert_stale_abort_v4(
            first_event,
            replacement.job,
            BuildJobState::Building,
            &fixture,
            &mut state,
            &mut tx,
        )
        .await?;
        tx.commit().await?;
        drop(fixture);
        test.close().await;
        Ok(())
    }

    async fn claim_running_job(
        test: &TestDb,
        fixture: &Fixture,
        job_id: JobId,
    ) -> Result<JobLease> {
        let lease = PgBuildJobQueue::new(test.db())
            .claim_matching(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: fixture.epoch.arch.clone(),
                    host_arch: fixture.epoch.arch.clone(),
                    session_id: "abort-session".into(),
                },
                1,
                Duration::from_secs(60),
                "abort-worker",
                &mut MatchCursor::default(),
                |candidate| candidate.id == job_id,
            )
            .await?
            .pop()
            .context("claim job for abort")?
            .item
            .lease;
        let mut tx = test.db().pool().begin().await?;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        tx.commit().await?;
        Ok(lease)
    }

    async fn assert_stale_abort_v4(
        event: RepoAbortV4,
        expected_job: JobAttempt,
        expected_state: BuildJobState,
        fixture: &Fixture,
        state: &mut ArchState,
        tx: &mut PgTransaction<'_>,
    ) -> Result<()> {
        let mut queue = Lookat::default();
        apply(
            (Event::RepoAbortV4(event), OffsetDateTime::UNIX_EPOCH, 1),
            &fixture.epoch,
            state,
            &mut queue,
            &mut BTreeSet::new(),
            tx,
        )
        .await?;
        assert_eq!(queue.pop(0), None);
        let job = PgBuildJobs
            .locate(tx, expected_job.id)
            .await?
            .context("locate job after stale abort")?;
        assert_eq!(job.job, expected_job);
        assert_eq!(job.state, expected_state);
        assert_eq!(job.cancel_mode, None);
        Ok(())
    }

    #[tokio::test]
    async fn composition_rebuild_filters_units_and_batches_a_whole_repository() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let mut tx = test.db().pool().begin().await?;
        let project = PgProjects
            .get_by_name(&mut tx, &"Project".parse()?)
            .await?
            .context("fixture project")?;
        install_role(&mut tx, project.id, YoctoRole::Composition).await?;
        let units = (0..257)
            .map(|index| {
                Ok((
                    format!("recipe-{index:03}:machine").parse::<MultibuildName>()?,
                    PackageStatus {
                        code: if index == 0 {
                            PackageCode::Failed
                        } else {
                            PackageCode::Succeeded
                        },
                        details: None,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let selected = units.first_key_value().context("fixture units")?.0.clone();
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Finished,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: units,
                    },
                    lastcheck: None,
                },
            )
            .await?;

        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let mut dirty = BTreeSet::new();
        let mut rebuild = RepoRebuildV1::new(project.name);
        rebuild.repository_id = Some(fixture.target.repository_id);
        rebuild.arch = Some(fixture.epoch.arch.clone());
        for (package, code, expected) in [
            (Some(selected.clone()), Some(PackageCode::Succeeded), 0),
            (None, Some(PackageCode::Failed), 1),
            (None, None, 257),
        ] {
            rebuild.package = package;
            rebuild.code = code;
            apply(
                (
                    Event::RepoRebuildV1(rebuild.clone()),
                    OffsetDateTime::UNIX_EPOCH,
                    1,
                ),
                &fixture.epoch,
                &mut state,
                &mut queue,
                &mut dirty,
                &mut tx,
            )
            .await?;
            let pending = pending_rebuilds(&mut tx, &fixture.target).await?;
            assert_eq!(pending.len(), expected);
            assert_eq!(
                pending.first().map(|(unit, _)| unit),
                (expected > 0).then_some(&selected)
            );
            assert_eq!(
                queue.pop(0),
                (expected > 0).then_some(fixture.target.repository_id)
            );
            assert!(
                dirty.is_empty(),
                "rebuilds do not invalidate ordinary build metadata"
            );
        }
        tx.commit().await?;
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn guarded_rebuild_and_wipe_only_wake_the_accepted_repository() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let mut tx = test.db().pool().begin().await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        let id = fixture.target.repository_id;
        for repository_id in [id + 1, id] {
            let mut rebuild = RepoRebuildV1::new("Project".parse()?);
            rebuild.repository = Some("standard".parse()?);
            rebuild.arch = Some(fixture.epoch.arch.clone());
            rebuild.package = Some("selected".parse()?);
            rebuild.repository_id = Some(repository_id);
            let mut wipe = RepoWipeV1::new(rebuild.project.clone());
            wipe.repository = rebuild.repository.clone();
            wipe.arch = rebuild.arch.clone();
            wipe.package = rebuild.package.clone();
            wipe.repository_id = rebuild.repository_id;
            for (event_id, event) in [
                (9, Event::RepoRebuildV1(rebuild)),
                (4, Event::RepoWipeV1(wipe)),
            ] {
                let mut queue = Lookat::default();
                let mut dirty = BTreeSet::new();
                apply(
                    (event, OffsetDateTime::UNIX_EPOCH, event_id),
                    &fixture.epoch,
                    &mut state,
                    &mut queue,
                    &mut dirty,
                    &mut tx,
                )
                .await?;
                assert_eq!(queue.pop(0), (id == repository_id).then_some(id));
                assert_eq!(dirty.contains(&id), id == repository_id);
                let stored = PgPrpaState.load(&mut tx, &fixture.target).await?;
                if id == repository_id {
                    let lastcheck = stored
                        .and_then(|row| row.content.lastcheck)
                        .context("persisted operator checkpoint")?;
                    assert_eq!(
                        scc_operator_event(&lastcheck, [&"selected".parse()?]),
                        Some(event_id)
                    );
                    assert_eq!(scc_operator_event(&lastcheck, [&"other".parse()?]), None);
                } else {
                    assert!(stored.is_none());
                }
            }
        }
        tx.commit().await?;
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn rebuild_invalidates_only_matching_queued_inputs_durably() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let id = fixture.target.repository_id;
        let mut queued = json!({
            "selected": {"job_id": 1, "fingerprint": "v1:01"},
            "selected:flavor": {"job_id": 2, "fingerprint": "v1:02"},
            "unreported": {"job_id": 3, "fingerprint": "v1:03"},
        });
        let scheduled = PackageStatus {
            code: PackageCode::Scheduled,
            details: None,
        };
        let mut tx = pool.begin().await?;
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Building,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::from([
                            ("selected".parse()?, scheduled.clone()),
                            ("selected:flavor".parse()?, scheduled),
                        ]),
                    },
                    lastcheck: Some(json!({"queued_inputs": queued, "notready": ["other"]})),
                },
            )
            .await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        let mut average = BuildAverage::default();
        let project = RepoRebuildV1::new("Project".parse()?);
        let target = ("x86_64", "standard", id);
        let flavor = "selected:flavor";
        let selector = (flavor, PackageCode::Scheduled);
        for (target, selector, remove) in [
            (
                Some(("aarch64", "standard", id)),
                Some(selector.clone()),
                None,
            ),
            (Some(("x86_64", "other", id)), Some(selector.clone()), None),
            (
                Some(("x86_64", "standard", id + 1)),
                Some(selector.clone()),
                None,
            ),
            (Some(target), Some((flavor, PackageCode::Failed)), None),
            (Some(target), Some(selector), Some(flavor)),
            (
                Some(target),
                Some(("unreported", PackageCode::Unknown)),
                Some("unreported"),
            ),
            (None, None, Some("selected")),
        ] {
            let mut rebuild = project.clone();
            if let Some((arch, repository, repository_id)) = target {
                rebuild.arch = Some(arch.parse()?);
                rebuild.repository = Some(repository.parse()?);
                rebuild.repository_id = Some(repository_id);
            }
            if let Some((package, code)) = selector {
                rebuild.package = Some(package.parse()?);
                rebuild.code = Some(code);
            }
            append_event(pool, &consumer, &rebuild).await?;
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;

            if let Some(name) = remove {
                queued.as_object_mut().expect("queued inputs").remove(name);
            }
            let mut conn = pool.acquire().await?;
            let mut reloaded = ArchState::default();
            reloaded.reload(&mut conn, &fixture.epoch.arch).await?;
            let lastcheck = reloaded
                .state(id)
                .and_then(|state| state.lastcheck.as_ref())
                .context("reloaded lastcheck after rebuild")?;
            assert_eq!(lastcheck["queued_inputs"], queued, "{rebuild:?}");
            assert_eq!(lastcheck["notready"], json!(["other"]));
        }
        drop(fixture);
        test.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn restart_events_discard_only_live_attempts_in_scope() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await?;
        let building = fixture.job(&mut tx, "running").await;
        let dispatched = fixture.job(&mut tx, "assigned").await;
        let scheduled = fixture.job(&mut tx, "queued").await;
        tx.commit().await?;

        let claims = PgBuildJobQueue::new(test.db())
            .claim_matching(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: fixture.epoch.arch.clone(),
                    host_arch: fixture.epoch.arch.clone(),
                    session_id: "restart-session".into(),
                },
                2,
                Duration::from_secs(60),
                "restart-worker",
                &mut MatchCursor::default(),
                |candidate| candidate.id != scheduled,
            )
            .await?;
        let lease = claims
            .into_iter()
            .map(|claim| claim.item.lease)
            .find(|lease| lease.job.id == building)
            .context("claim running job")?;
        let mut tx = pool.begin().await?;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        let mut state = ArchState::default();
        state.reload(&mut tx, &fixture.epoch.arch).await?;
        tx.commit().await?;

        let temp = tempfile::tempdir()?;
        let checker = Checker::new(
            pool.clone(),
            empty_storage(temp.path())?,
            temp.path().into(),
        );
        let mut average = BuildAverage::default();
        let consumer = consumer(pool, &fixture.epoch.arch).await?;
        let mut queue = Lookat::default();
        for (arch, package, matching, running_mode, assigned_mode) in [
            ("aarch64", None, false, None, None),
            ("x86_64", Some("queued"), true, None, None),
            (
                "x86_64",
                Some("running"),
                true,
                Some(CancelMode::Discard),
                None,
            ),
            (
                "x86_64",
                None,
                true,
                Some(CancelMode::Discard),
                Some(CancelMode::Discard),
            ),
        ] {
            let mut event = RepoAbortV2::new("Project".parse()?, AbortMode::Restart);
            event.repository = Some("standard".parse()?);
            event.arch = Some(arch.parse()?);
            event.package = package.map(str::parse).transpose()?;
            append_event(pool, &consumer, &event).await?;
            process_batch(
                &consumer,
                &fixture.epoch,
                &mut state,
                &mut queue,
                &checker,
                &mut average,
            )
            .await?;
            assert_eq!(
                queue.pop(0),
                matching.then_some(fixture.target.repository_id)
            );

            let mut conn = pool.acquire().await?;
            for (id, expected_state, expected_mode) in [
                (building, BuildJobState::Building, running_mode),
                (dispatched, BuildJobState::Dispatched, assigned_mode),
                (scheduled, BuildJobState::Scheduled, None),
            ] {
                let job = PgBuildJobs
                    .locate(&mut conn, id)
                    .await?
                    .context("locate job after restart event")?;
                assert_eq!(job.state, expected_state, "job {id:?} after {event:?}");
                assert_eq!(job.cancel_mode, expected_mode, "job {id:?} after {event:?}");
            }
        }
        drop(fixture);
        test.close().await;
        Ok(())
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
