//! The leader-owned scheduling loop for a single architecture.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::build::diagnostics::prune_decisions;
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, FailureStage, PgBuildJobs};
use obsr_db::build::prpa_state::{
    PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::scc::ledger::{self, Completion, CompletionStatus};
use obsr_db::build::scheduling::{SchedulingTarget, TargetJob, list_target_jobs};
use obsr_db::build::{BuildError, SchedulerEpoch, lock_repository_writer};
use obsr_db::pool::Db;
use obsr_db::wakeup::{PgWakeupBus, Subscription as _, Topic, Wakeup, WakeupBus as _};
use obsr_db::yocto::tasks::parse_planner_hint;
use obsr_model::types::{Arch, PackageCode};
use obsr_model::yocto::YoctoRole;
use obsr_storage_client::StorageClient;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::time::{self, Instant, Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::checker::Checker;
use crate::conflict::{ConflictCause, ConflictStreaks, conflict_cause};
use crate::core::lookat::{Lookat, Priority};
use crate::leader::{Election, Exit, build_error};
use crate::meta::read_job_format;
use crate::sources::Sources;
use crate::state::{ArchState, empty_dirty_state};
use crate::status::{BuildAverage, LeaderStatus, SchedulerStatus};
use crate::yocto::{self, YoctoOptions};
use crate::{events, score};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const SCORE_INTERVAL: Duration = Duration::from_secs(30);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);
const CHECK_RETRY: Duration = Duration::from_secs(15);
const YOCTO_RECOVERY: Duration = Duration::from_secs(10);
// Match the worker's build.timeout default when the site does not override it.
pub(crate) const DEFAULT_SCC_JOB_TIMEOUT: Duration = Duration::from_secs(86_400);
const EXHAUSTED_LIMIT: u32 = 64;
const DIAGNOSTICS_PRUNE_BATCH: NonZeroU32 =
    NonZeroU32::new(1024).expect("diagnostics maintenance needs a nonzero batch");
const EXHAUSTED_REASON: &str = "build attempts exhausted";

/// Schedules all configured repositories for one architecture.
#[derive(Debug)]
pub struct Scheduler {
    db: Db,
    storage: StorageClient,
    arch: Arch,
    sources: Sources,
    pod: String,
    yocto: Option<YoctoOptions>,
    scc_job_timeout: Duration,
    status: watch::Sender<SchedulerStatus>,
}

impl Scheduler {
    /// Builds a scheduler; election and storage access start in [`Self::run`].
    #[must_use]
    pub fn new(db: Db, storage: StorageClient, arch: Arch, cache: PathBuf, pod: String) -> Self {
        Self {
            db,
            sources: Sources::new(storage.clone(), cache),
            storage,
            arch,
            pod,
            yocto: None,
            scc_job_timeout: DEFAULT_SCC_JOB_TIMEOUT,
            status: watch::Sender::new(SchedulerStatus::Standby),
        }
    }

    /// Sets the site job timeout used for bounded SCC no-progress warnings.
    /// This does not change the execution timeout configured on workers.
    #[must_use]
    pub fn with_scc_job_timeout(mut self, seconds: NonZeroU64) -> Self {
        self.scc_job_timeout = Duration::from_secs(seconds.get());
        self
    }

    /// Enables Yocto composition planning with an authenticated artifact reader.
    #[must_use]
    pub fn with_yocto(mut self, options: YoctoOptions) -> Self {
        self.yocto = Some(options);
        self
    }

    /// Subscribes to leadership and statistics before [`Self::run`] takes ownership.
    #[must_use]
    pub fn status(&self) -> watch::Receiver<SchedulerStatus> {
        self.status.subscribe()
    }

    /// Shares immutable source and repository caches with a read-only RPC
    /// server. Serving requests does not depend on acquiring leadership.
    #[must_use]
    pub fn buildinfo_server(
        &self,
        max_concurrency: std::num::NonZeroU32,
    ) -> crate::BuildInfoServer {
        crate::BuildInfoServer::new(
            self.db.pool().clone(),
            self.sources.clone(),
            self.arch.clone(),
            max_concurrency,
        )
    }

    /// Competes for leadership and checks repositories until cancellation.
    ///
    /// # Errors
    ///
    /// Returns an error if the leader cannot restore state, consume events,
    /// or maintain the dispatch queue.
    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let election = Election::new(&self.db, &self.arch);
        while let Some(session) = election.acquire(&self.pod, &shutdown).await? {
            tracing::info!(arch = %self.arch, epoch = session.epoch.epoch, "scheduler elected");
            let exit = session.run(&shutdown, self.lead(&session.epoch)).await?;
            drop(session);
            match exit {
                Exit::Shutdown => return Ok(()),
                Exit::Lost => tracing::warn!(arch = %self.arch, "scheduler leadership lost"),
            }
        }
        Ok(())
    }

    async fn lead(&self, epoch: &SchedulerEpoch) -> Result<()> {
        let mut buildavg = BuildAverage::default();
        let report = LeaderReport::new(&self.status, epoch.epoch, buildavg.value());
        let bus = PgWakeupBus::connect(&self.db)
            .await
            .context("connect scheduler wakeups")?;
        let mut subscription = bus.subscribe(&[Topic::Events, Topic::Dispatch]).await?;
        let pool = self.db.pool();
        let consumer = events::consumer(pool, &self.arch).await?;
        let service_consumer = events::service_consumer(pool, &self.arch).await?;
        let transfer_consumer = events::transfer_consumer(pool, &self.arch).await?;
        let scc_consumer = events::scc_consumer(pool, &self.arch).await?;
        let yocto_consumer = events::yocto_consumer(pool, &self.arch).await?;
        let checker =
            Checker::with_sources(pool.clone(), self.storage.clone(), self.sources.clone())
                .with_scc_job_timeout(self.scc_job_timeout);
        checker.invalidate_links();
        let mut state = ArchState::default();
        {
            let mut conn = pool.acquire().await?;
            state
                .reload(&mut conn, &self.arch)
                .await
                .context("restore scheduler state")?;
        }

        let mut queue = Lookat::default();
        let mut yocto_due = BTreeMap::new();
        let mut scc_due = BTreeMap::new();
        let mut held_components = BTreeMap::new();
        let held_metric = metrics::gauge!("scc_held", "arch" => self.arch.as_str().to_owned());
        held_metric.set(0.0);
        enqueue_sweep(&state, &mut queue);
        let mut conflicts = ConflictStreaks::new();
        let origin = Instant::now();
        let mut poll = interval(POLL_INTERVAL);
        let mut rescore = interval(SCORE_INTERVAL);
        let mut sweep = interval(SWEEP_INTERVAL);
        let exhausted_hint = format!("exhausted:{}", self.arch);
        let job_hint = format!("job:{}", self.arch);
        let mut events_pending = true;
        let mut service_events_pending = true;
        let mut transfer_events_pending = true;
        let mut scc_events_pending = true;
        let mut yocto_events_pending = true;
        let mut exhausted_pending = settle_exhausted(pool, epoch, &mut state, &mut queue).await?;
        let mut yocto_settlement_pending = true;
        let mut checks_pending = true;
        score::refresh(pool, epoch)
            .await
            .context("refresh initial dispatch scores")?;

        loop {
            report.update(&queue, &state, &buildavg);
            tokio::select! {
                _ = poll.tick() => {
                    let now = origin.elapsed();
                    enqueue_due(&mut yocto_due, &mut queue, now, Priority::Low);
                    enqueue_due(&mut scc_due, &mut queue, now, Priority::Med);
                    events_pending = true;
                    service_events_pending = true;
                    transfer_events_pending = true;
                    scc_events_pending = true;
                    yocto_events_pending = true;
                    exhausted_pending = true;
                    yocto_settlement_pending = true;
                    checks_pending = true;
                }
                _ = sweep.tick() => {
                    let mut conn = pool.acquire().await?;
                    state.reload(&mut conn, &self.arch).await.context("reload scheduling targets")?;
                    conflicts.retain(|id| state.targets.contains_key(&id));
                    yocto_due.retain(|&id, _| is_composition(&state, id));
                    scc_due.retain(|id, _| state.targets.contains_key(id) && !is_composition(&state, *id));
                    held_components.retain(|id, _| state.targets.contains_key(id));
                    held_metric.set(held_components.values().sum::<u32>());
                    checker.invalidate_links();
                    enqueue_sweep(&state, &mut queue);
                    checks_pending = true;
                }
                _ = rescore.tick() => {
                    score::refresh(pool, epoch).await.context("refresh periodic dispatch scores")?;
                    let mut tx = pool.begin().await?;
                    prune_decisions(&mut tx, DIAGNOSTICS_PRUNE_BATCH).await?;
                    tx.commit().await?;
                }
                wakeup = subscription.recv() => match wakeup {
                    Some(Wakeup::Hint { topic: Topic::Events, .. }) => {
                        events_pending = true;
                        service_events_pending = true;
                        transfer_events_pending = true;
                        scc_events_pending = true;
                        yocto_events_pending = true;
                    }
                    Some(Wakeup::Hint { topic: Topic::Dispatch, hint }) => {
                        if hint == exhausted_hint {
                            exhausted_pending = true;
                        } else if hint == job_hint {
                            yocto_settlement_pending = true;
                        } else if wake_yocto_hint(&state, &mut queue, &self.arch, &hint) {
                            checks_pending = true;
                        }
                    }
                    Some(Wakeup::Resync) => {
                        events_pending = true;
                        service_events_pending = true;
                        transfer_events_pending = true;
                        scc_events_pending = true;
                        yocto_events_pending = true;
                        exhausted_pending = true;
                        yocto_settlement_pending = true;
                        wake_yocto_after_resync(&state, &mut queue);
                        checks_pending = true;
                    }
                    None => anyhow::bail!("scheduler wakeup subscription closed"),
                    Some(_) => {}
                },
                () = async {}, if events_pending => {
                    events_pending = events::process_batch(&consumer, epoch, &mut state, &mut queue, &checker, &mut buildavg).await?;
                    conflicts.retain(|id| state.targets.contains_key(&id));
                    yocto_due.retain(|&id, _| is_composition(&state, id));
                    scc_due.retain(|id, _| state.targets.contains_key(id) && !is_composition(&state, *id));
                    checks_pending = true;
                }
                () = async {}, if service_events_pending => {
                    service_events_pending = events::process_service_batch(&service_consumer, epoch, &mut state, &mut queue, &checker, &mut buildavg).await?;
                    checks_pending = true;
                }
                () = async {}, if transfer_events_pending => {
                    transfer_events_pending = events::process_transfer_batch(&transfer_consumer, epoch, &mut state, &mut queue, &checker, &mut buildavg).await?;
                    checks_pending = true;
                }
                () = async {}, if scc_events_pending => {
                    scc_events_pending = events::process_scc_batch(&scc_consumer, epoch, &mut state, &mut queue, &checker, &mut buildavg).await?;
                    checks_pending = true;
                }
                () = async {}, if yocto_events_pending => {
                    yocto_events_pending = events::process_yocto_batch(&yocto_consumer, epoch, &state, &mut queue).await?;
                    checks_pending = true;
                }
                () = async {}, if exhausted_pending => {
                    exhausted_pending = settle_exhausted(pool, epoch, &mut state, &mut queue).await?;
                    checks_pending = true;
                }
                () = async {}, if yocto_settlement_pending => {
                    yocto_settlement_pending = yocto::settle::sweep(pool, epoch, |id| {
                        if is_composition(&state, id) {
                            queue.wake(id, Priority::High);
                        }
                    }).await?;
                    checks_pending = true;
                }
                () = async {}, if checks_pending => {
                    let Some(id) = queue.pop(origin.elapsed().as_secs()) else {
                        checks_pending = false;
                        continue;
                    };
                    yocto_due.remove(&id);
                    scc_due.remove(&id);
                    let Some(target) = state.targets.get(&id) else {
                        continue;
                    };
                    report.update(&queue, &state, &buildavg);
                    let started = Instant::now();
                    match self.check_yocto(epoch, target).await {
                        Ok(yocto::Check::Traditional) => {}
                        Ok(yocto::Check::SourceOnly) => continue,
                        Ok(yocto::Check::Composition { update, next }) => {
                            if let Some(update) = update {
                                state.set_state(id, update);
                            }
                            match next {
                                yocto::Recheck::Recover => {
                                    queue.push(id, Priority::Low);
                                    queue.delay(id, origin.elapsed().as_secs() + YOCTO_RECOVERY.as_secs());
                                }
                                yocto::Recheck::PollAfter(delay) => {
                                    // Keep future polls out of the queue-age metric.
                                    yocto_due.insert(id, origin.elapsed().saturating_add(delay));
                                }
                                yocto::Recheck::Idle => {}
                            }
                            continue;
                        }
                        Err(error) => {
                            let Some(retry) = CheckRetry::for_error(&error) else {
                                return Err(error);
                            };
                            tracing::warn!(repository_id = id, error = %error, "Yocto planning check failed");
                            retry.enqueue(&mut queue, id, origin.elapsed().as_secs());
                            continue;
                        }
                    }
                    let result = checker.check(epoch, id, &state.targets, state.states()).await;
                    metrics::histogram!("obsr_scheduler_check_seconds").record(started.elapsed());
                    let (project, repository, arch) =
                        (&target.project, &target.repository, &target.target.arch);
                    match result {
                        Ok(checked) => {
                            if let Some(remaining) = checked.scc_stall_due {
                                scc_due.insert(id, started.duration_since(origin).saturating_add(remaining));
                            }
                            if checked.scc_held == 0 {
                                held_components.remove(&id);
                            } else {
                                held_components.insert(id, u32::try_from(checked.scc_held)?);
                            }
                            held_metric.set(held_components.values().sum::<u32>());
                            let policy_changed = checked.stale.contains(&ConflictCause::Policy);
                            complete_check(
                                &mut queue,
                                &mut conflicts,
                                id,
                                format_args!("{project}/{repository}/{arch}"),
                                &checked.stale,
                            );
                            if checked.scc_recheck {
                                queue.push(id, Priority::Med);
                            }
                            if notready_packages(state.state(id)) != notready_packages(Some(&checked.state)) {
                                for dependent in state.path_dependents(id) {
                                    queue.push(dependent, Priority::Next);
                                }
                            }
                            state.set_state(id, checked.state);
                            if !checked.preserve_links {
                                state.replace_links(id, checked.links, checked.link_projects);
                            }
                            if policy_changed {
                                let mut conn = pool.acquire().await?;
                                state.reload(&mut conn, &epoch.arch).await.context("reload stale publication inputs")?;
                                yocto_due.retain(|&id, _| is_composition(&state, id));
                            }
                            if checked.created != 0 {
                                score::refresh(pool, epoch).await.context("score new scheduling jobs")?;
                            }
                        }
                        Err(error) => {
                            let Some(retry) = CheckRetry::for_error(&error) else {
                                return Err(error);
                            };
                            match retry {
                                CheckRetry::Conflict(cause) => conflicts.retried(
                                    id,
                                    format_args!("{project}/{repository}/{arch}"),
                                    cause,
                                ),
                                CheckRetry::Failed => {
                                    conflicts.clear(id);
                                    tracing::warn!(repository_id = id, error = %error, "prpa check failed");
                                }
                            }
                            if matches!(retry, CheckRetry::Conflict(ConflictCause::Snapshot)) {
                                let mut conn = pool.acquire().await?;
                                if let Some(winner) = PgPrpaState.load(&mut conn, &target.target).await? {
                                    if notready_packages(state.state(id)) != notready_packages(Some(&winner.content)) {
                                        for dependent in state.path_dependents(id) {
                                            queue.push(dependent, Priority::Next);
                                        }
                                    }
                                    state.set_state(id, winner.content);
                                }
                            } else {
                                let mut tx = pool.begin().await?;
                                PgPrpaState.mark_dirty(&mut tx, epoch, std::slice::from_ref(&target.target)).await?;
                                tx.commit().await?;
                                state.update_state(id, |previous| previous.dirty = true);
                            }
                            if matches!(retry, CheckRetry::Conflict(ConflictCause::Policy | ConflictCause::Snapshot)) {
                                let mut conn = pool.acquire().await?;
                                state.reload(&mut conn, &epoch.arch).await.context("reload scheduling targets after conflict")?;
                                yocto_due.retain(|&id, _| is_composition(&state, id));
                            }
                            if state.targets.contains_key(&id) {
                                retry.enqueue(&mut queue, id, origin.elapsed().as_secs());
                            }
                        }
                    }
                }
            }
        }
    }

    async fn check_yocto(
        &self,
        epoch: &SchedulerEpoch,
        target: &SchedulingTarget,
    ) -> Result<yocto::Check> {
        match target.yocto_role {
            None => Ok(yocto::Check::Traditional),
            Some(YoctoRole::Layer | YoctoRole::Bitbake) => Ok(yocto::Check::SourceOnly),
            Some(YoctoRole::Composition) => {
                yocto::settle::preflight(self.db.pool(), epoch, &target.target).await?;
                yocto::check(
                    self.db.pool(),
                    &self.storage,
                    self.yocto.as_ref(),
                    epoch,
                    target,
                )
                .await
            }
        }
    }
}

fn complete_check(
    queue: &mut Lookat,
    conflicts: &mut ConflictStreaks,
    id: i64,
    prpa: fmt::Arguments<'_>,
    stale: &BTreeSet<ConflictCause>,
) {
    conflicts.committed(id, prpa, stale);
    if !stale.is_empty() {
        queue.push(id, Priority::Med);
    }
}

#[derive(Clone, Copy)]
enum CheckRetry {
    Conflict(ConflictCause),
    Failed,
}

impl CheckRetry {
    fn for_error(error: &anyhow::Error) -> Option<Self> {
        if matches!(build_error(error), Some(BuildError::Fenced)) {
            return None;
        }
        Some(conflict_cause(error).map_or(Self::Failed, Self::Conflict))
    }

    fn enqueue(self, queue: &mut Lookat, id: i64, now: u64) {
        queue.push(id, Priority::Med);
        let delay = match self {
            Self::Conflict(ConflictCause::Wipe) => return,
            Self::Conflict(_) => POLL_INTERVAL,
            Self::Failed => CHECK_RETRY,
        };
        queue.delay(id, now + delay.as_secs());
    }
}

fn notready_packages(state: Option<&PrpaStateUpdate>) -> Option<&[Value]> {
    state?
        .lastcheck
        .as_ref()?
        .get("notready")?
        .as_array()
        .filter(|packages| !packages.is_empty())
        .map(Vec::as_slice)
}

fn interval(period: Duration) -> Interval {
    let mut interval = time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    interval
}

fn enqueue_sweep(state: &ArchState, queue: &mut Lookat) {
    for id in state.dependency_order() {
        queue.push(id, Priority::Low);
    }
}

fn is_composition(state: &ArchState, id: i64) -> bool {
    state
        .targets
        .get(&id)
        .is_some_and(|target| target.yocto_role == Some(YoctoRole::Composition))
}

fn wake_yocto_hint(state: &ArchState, queue: &mut Lookat, arch: &Arch, hint: &str) -> bool {
    if let Some((hint_arch, id)) = parse_planner_hint(hint)
        && hint_arch == arch.as_str()
        && state.targets.contains_key(&id)
    {
        queue.wake(id, Priority::High);
        return true;
    }
    false
}

fn wake_yocto_after_resync(state: &ArchState, queue: &mut Lookat) {
    for (&id, target) in &state.targets {
        if target.yocto_role == Some(YoctoRole::Composition) {
            queue.wake(id, Priority::Low);
        }
    }
}

fn enqueue_due(
    due: &mut BTreeMap<i64, Duration>,
    queue: &mut Lookat,
    now: Duration,
    priority: Priority,
) {
    due.retain(|&id, ready| {
        if *ready > now {
            return true;
        }
        queue.push(id, priority);
        false
    });
}

async fn settle_exhausted(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    queue: &mut Lookat,
) -> Result<bool> {
    let mut conn = pool.acquire().await?;
    let attempts = PgBuildJobs
        .exhausted(&mut conn, &epoch.arch, EXHAUSTED_LIMIT)
        .await?;
    if attempts.is_empty() {
        return Ok(false);
    }
    let has_more = attempts.len() == EXHAUSTED_LIMIT as usize;
    let mut targets = BTreeMap::new();
    for attempt in &attempts {
        if let Some(location) = PgBuildJobs.locate(&mut conn, attempt.id).await?
            && location.job == *attempt
            && location.state == BuildJobState::Scheduled
        {
            targets
                .entry(location.target.repository_id)
                .or_insert(location.target);
        }
    }
    drop(conn);
    if targets.is_empty() {
        return Ok(has_more);
    }

    let attempts: HashSet<_> = attempts.into_iter().collect();
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    epoch.fence(&mut tx).await?;
    let at = crate::clock(&mut tx).await?.unix_timestamp();
    let mut changes = BTreeMap::new();
    for (id, target) in targets {
        lock_repository_writer(&mut tx, &target).await?;
        for job in list_target_jobs(&mut tx, &target).await? {
            if job.state != BuildJobState::Scheduled || !attempts.contains(&job.job) {
                continue;
            }
            match PgBuildJobs
                .mark_failed(
                    &mut tx,
                    job.job,
                    FailureStage::Scheduling(epoch),
                    EXHAUSTED_REASON,
                )
                .await
            {
                // A concurrent cancellation can settle the attempt after the scan.
                Err(BuildError::InvalidTransition) => continue,
                result => result.context("settle exhausted build job")?,
            }
            if ledger::settle(&mut tx, &target, Completion::Failed(job.job)).await?
                != CompletionStatus::Untracked
            {
                // A bounded job's terminal outcome is private. The durable slot
                // event wakes its owner without changing the public checkpoint.
                continue;
            }
            if state.targets.contains_key(&id) {
                let format = read_job_format(&mut tx, job.job.id).await?;
                let previous = changes
                    .entry(id)
                    .or_insert_with(|| state.state(id).cloned().unwrap_or_else(empty_dirty_state));
                record_exhaustion(previous, job, at, format)?;
            }
        }
        if let Some(update) = changes.get(&id) {
            PgPrpaState
                .store_if_changed(&mut tx, epoch, &target, update)
                .await?;
        }
    }
    tx.commit().await?;
    for (id, update) in changes {
        state.set_state(id, update);
        queue.push(id, Priority::Med);
        for dependent in state.path_dependents(id) {
            queue.push(dependent, Priority::Next);
        }
    }
    Ok(has_more)
}

fn record_exhaustion(
    state: &mut PrpaStateUpdate,
    job: TargetJob,
    at: i64,
    format: Option<RepositoryFormat>,
) -> Result<()> {
    state.dirty = true;
    let lastcheck = state.lastcheck.get_or_insert_with(|| json!({}));
    let binary = format.map(RepositoryFormat::binary);
    let mut record = json!({"job": job.job.id, "attempt": job.job.attempt, "srcmd5": job.srcmd5, "at": at, "binary": binary});
    let name = job.package_name.as_str();
    if let Some(meta) = lastcheck
        .get("jobs")
        .and_then(|jobs| jobs.get(name))
        .and_then(Value::as_str)
    {
        record["meta_md5"] = json!(meta);
    }
    lastcheck
        .as_object_mut()
        .context("invalid scheduler lastcheck")?
        .entry("exhausted")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("invalid scheduler exhaustion checkpoint")?
        .insert(name.to_owned(), record);
    state.packstatus.packages.insert(
        job.package_name,
        PackageStatus {
            code: PackageCode::Failed,
            details: Some(EXHAUSTED_REASON.to_owned()),
        },
    );
    Ok(())
}

struct LeaderReport<'a> {
    status: &'a watch::Sender<SchedulerStatus>,
    epoch: i64,
    gauges: QueueGauges,
}

impl<'a> LeaderReport<'a> {
    fn new(status: &'a watch::Sender<SchedulerStatus>, epoch: i64, buildavg: f64) -> Self {
        status.send_replace(SchedulerStatus::Leader(LeaderStatus {
            epoch,
            booting: true,
            high: 0,
            med: 0,
            low: 0,
            next: 0,
            notready: 0,
            oldest_queued_at: None,
            buildavg,
        }));
        Self {
            status,
            epoch,
            gauges: QueueGauges::new(),
        }
    }

    fn update(&self, queue: &Lookat, state: &ArchState, buildavg: &BuildAverage) {
        let leader = LeaderStatus {
            epoch: self.epoch,
            booting: false,
            high: queue.len(Priority::High) as u64,
            med: queue.len(Priority::Med) as u64,
            low: queue.len(Priority::Low) as u64,
            next: queue.len(Priority::Next) as u64,
            notready: state.notready(),
            oldest_queued_at: queue.oldest_queued_at(),
            buildavg: buildavg.value(),
        };
        self.gauges.update(&leader);
        let next = SchedulerStatus::Leader(leader);
        self.status.send_if_modified(|current| {
            if *current == next {
                return false;
            }
            *current = next;
            true
        });
    }
}

impl Drop for LeaderReport<'_> {
    fn drop(&mut self) {
        self.status.send_replace(SchedulerStatus::Standby);
    }
}

struct QueueGauges([(Priority, metrics::Gauge); 4]);

impl QueueGauges {
    fn new() -> Self {
        Self([
            (
                Priority::High,
                metrics::gauge!("obsr_scheduler_lookat_queue", "queue" => "high"),
            ),
            (
                Priority::Med,
                metrics::gauge!("obsr_scheduler_lookat_queue", "queue" => "med"),
            ),
            (
                Priority::Low,
                metrics::gauge!("obsr_scheduler_lookat_queue", "queue" => "low"),
            ),
            (
                Priority::Next,
                metrics::gauge!("obsr_scheduler_lookat_queue", "queue" => "next"),
            ),
        ])
    }

    fn update(&self, status: &LeaderStatus) {
        for (priority, gauge) in &self.0 {
            let len = match priority {
                Priority::High => status.high,
                Priority::Med => status.med,
                Priority::Low => status.low,
                Priority::Next => status.next,
            };
            gauge.set(len as f64);
        }
    }
}

impl Drop for QueueGauges {
    fn drop(&mut self) {
        for (_, gauge) in &self.0 {
            gauge.set(0.0);
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use std::path::Path;
    use std::sync::Arc;

    use anyhow::Result;
    use obsr_db::build::jobs::{BuildJobRepository, NewBuildJob, PgBuildJobs};
    use obsr_db::build::meta::meta_md5;
    use obsr_db::build::{SchedulerEpoch, Target};
    use obsr_db::leader::{LeaderElector, Leadership};
    use obsr_db::pool::Db;
    use obsr_model::types::{JobId, ProjectName};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardRouter,
        StorageClient,
    };
    use sqlx::{PgPool, PgTransaction};

    use super::{ArchState, Lookat};

    pub(crate) const SRCMD5: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    pub(crate) const META: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  source";

    pub(crate) fn empty_storage(cache: &Path) -> Result<StorageClient> {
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

        Ok(StorageClient::new(
            ShardRouter::new(Arc::new(NoStorage)),
            ServiceToken::new(cache.join("unused-token")),
        )?)
    }

    pub(crate) struct Fixture {
        pub(crate) target: Target,
        pub(crate) epoch: SchedulerEpoch,
        _leadership: Leadership,
    }

    impl Fixture {
        pub(crate) async fn new(db: &Db) -> Self {
            let target = Target {
                repository_id: sqlx::query_scalar(
                    "WITH shards AS (
                         INSERT INTO storage_shards (kind, name, internal_url, external_url)
                         VALUES ('src', 'main', 'https://src.test', 'https://src.test'),
                                ('repo', 'main', 'https://repo.test', 'https://repo.test')
                         RETURNING id, kind
                     ), project AS (
                         INSERT INTO projects (name, src_shard_id, repo_shard_id)
                         SELECT 'Project', src.id, repo.id FROM shards src CROSS JOIN shards repo
                         WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id
                     ), repository AS (
                         INSERT INTO repositories (project_id, name)
                         SELECT id, 'standard' FROM project RETURNING id
                     )
                     INSERT INTO repository_architectures (repository_id, arch, position)
                     SELECT id, 'x86_64', 0 FROM repository RETURNING repository_id",
                )
                .fetch_one(db.pool())
                .await
                .expect("seed scheduling target"),
                arch: "x86_64".parse().expect("valid arch"),
            };
            let leadership = LeaderElector::new(db)
                .acquire(
                    &SchedulerEpoch::election_name(&target.arch),
                    "test-scheduler",
                )
                .await
                .expect("elect fixture scheduler")
                .expect("fixture lock is available");
            let epoch = SchedulerEpoch {
                arch: target.arch.clone(),
                epoch: leadership.epoch(),
            };
            Self {
                target,
                epoch,
                _leadership: leadership,
            }
        }

        pub(crate) async fn job(&self, tx: &mut PgTransaction<'_>, name: &str) -> JobId {
            PgBuildJobs
                .create(
                    tx,
                    &self.epoch,
                    NewBuildJob {
                        recipe_type: None,
                        recipe_max_jobs: None,
                        target: &self.target,
                        package_name: &name.parse().expect("valid package name"),
                        job_name: &format!("Project::standard::{name}-{SRCMD5}"),
                        srcmd5: &SRCMD5.parse().expect("valid source checksum"),
                        verifymd5: None,
                        rev: None,
                        versrel: "1-1",
                        bcnt: 1,
                        reason: Some("new build"),
                        buildinfo: "<buildinfo><file>source.spec</file></buildinfo>",
                        meta: META,
                        meta_md5: &meta_md5(META),
                        sign: false,
                        dispatch_score: 0.0,
                    },
                )
                .await
                .expect("schedule fixture job")
        }

        pub(crate) async fn settle_exhausted(
            &self,
            pool: &PgPool,
            state: &mut ArchState,
            queue: &mut Lookat,
        ) -> Result<bool> {
            super::settle_exhausted(pool, &self.epoch, state, queue).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use anyhow::Result;
    use obsr_db::build::BuildError;
    use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, PgBuildJobs};
    use obsr_db::build::meta::meta_md5;
    use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository};
    use obsr_db::testing::TestDb;
    use obsr_model::types::{MultibuildName, PackageCode};
    use obsr_model::yocto::YoctoRole;
    use serde_json::json;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use crate::conflict::{CheckConflict, ConflictCause, ConflictStreaks};
    use crate::status::SchedulerStatus;
    use crate::yocto::Check;

    use super::fixtures::{Fixture, META, SRCMD5, empty_storage};
    use super::{
        ArchState, CheckRetry, Lookat, Priority, Scheduler, complete_check, empty_dirty_state,
        enqueue_due, settle_exhausted, wake_yocto_after_resync, wake_yocto_hint,
    };

    #[test]
    fn autorev_poll_joins_queue_only_when_due() {
        let ready = Duration::from_secs(120);
        let mut due = BTreeMap::from([(17, ready)]);
        let mut queue = Lookat::default();

        enqueue_due(
            &mut due,
            &mut queue,
            ready - Duration::from_millis(1),
            Priority::Low,
        );
        assert!(queue.oldest_queued_at().is_none());
        enqueue_due(&mut due, &mut queue, ready, Priority::Low);
        assert_eq!(queue.pop(0), Some(17));
        enqueue_due(&mut due, &mut queue, ready, Priority::Low);
        assert_eq!(queue.pop(0), None);
    }

    #[tokio::test]
    async fn yocto_hint_and_resync_wake_targets_from_recovery_delay() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let mut state = ArchState::default();
        let mut conn = test.db().pool().acquire().await?;
        let arch = &fixture.epoch.arch;
        state.reload(&mut conn, arch).await?;
        let id = fixture.target.repository_id;
        let mut queue = Lookat::default();

        wake_yocto_after_resync(&state, &mut queue);
        assert_eq!(queue.pop(0), None, "traditional target is not woken");
        state
            .targets
            .get_mut(&id)
            .expect("fixture target")
            .yocto_role = Some(YoctoRole::Composition);
        queue.push(id, Priority::Low);
        queue.delay(id, 10);
        assert!(!wake_yocto_hint(
            &state,
            &mut queue,
            arch,
            &format!("yocto:aarch64:{id}")
        ));
        assert!(!wake_yocto_hint(
            &state,
            &mut queue,
            arch,
            &format!("yocto:{arch}:{}", id + 1)
        ));
        assert_eq!(queue.pop(0), None);
        assert!(wake_yocto_hint(
            &state,
            &mut queue,
            arch,
            &format!("yocto:{arch}:{id}")
        ));
        assert_eq!(queue.len(Priority::High), 1);
        assert_eq!(queue.pop(0), Some(id));

        queue.push(id, Priority::Low);
        queue.delay(id, 10);
        wake_yocto_after_resync(&state, &mut queue);
        assert_eq!(queue.pop(0), Some(id));
        Ok(())
    }

    #[tokio::test]
    async fn traditional_and_source_only_targets_bypass_yocto_database_access() -> Result<()> {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let temp = tempfile::tempdir()?;
        let scheduler = Scheduler::new(
            test.db().clone(),
            empty_storage(temp.path())?,
            fixture.epoch.arch.clone(),
            temp.path().into(),
            "test-scheduler".to_owned(),
        );
        let mut conn = test.db().pool().acquire().await?;
        let mut state = ArchState::default();
        state.reload(&mut conn, &fixture.epoch.arch).await?;
        let target = state
            .targets
            .get_mut(&fixture.target.repository_id)
            .expect("fixture target");
        let epoch = fixture.epoch.clone();
        drop(conn);
        drop(fixture);
        test.db().pool().close().await;

        assert!(matches!(
            scheduler.check_yocto(&epoch, target).await?,
            Check::Traditional
        ));
        for role in [YoctoRole::Layer, YoctoRole::Bitbake] {
            target.yocto_role = Some(role);
            assert!(matches!(
                scheduler.check_yocto(&epoch, target).await?,
                Check::SourceOnly
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn status_reports_booting_running_and_standby_after_shutdown() -> Result<()> {
        let test = TestDb::start().await;
        let temp = tempfile::tempdir()?;
        let scheduler = Scheduler::new(
            test.db().clone(),
            empty_storage(temp.path())?,
            "x86_64".parse()?,
            temp.path().into(),
            "test-scheduler".to_owned(),
        );
        let mut status = scheduler.status();
        assert_eq!(*status.borrow(), SchedulerStatus::Standby);

        // A watch channel can coalesce updates. Hold startup before consumer
        // registration until the receiver has observed the booting snapshot.
        let mut startup = test.db().pool().begin().await?;
        sqlx::query("LOCK TABLE event_consumers IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *startup)
            .await?;
        let shutdown = CancellationToken::new();
        let observe = async {
            status.changed().await?;
            let SchedulerStatus::Leader(booting) = *status.borrow_and_update() else {
                anyhow::bail!("expected a booting leader");
            };
            assert!(booting.booting);
            assert!(booting.epoch > 0);
            assert_eq!(
                [booting.high, booting.med, booting.low, booting.next],
                [0; 4]
            );
            assert_eq!(booting.notready, 0);
            assert!((booting.buildavg - 1200.0).abs() < 1e-9);

            startup.rollback().await?;
            status.changed().await?;
            let SchedulerStatus::Leader(running) = *status.borrow_and_update() else {
                anyhow::bail!("expected a running leader");
            };
            assert!(!running.booting);
            assert_eq!(running.epoch, booting.epoch);
            shutdown.cancel();
            Ok(())
        };
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(scheduler.run(shutdown.clone()), observe)
        })
        .await??;
        assert_eq!(*status.borrow(), SchedulerStatus::Standby);
        test.close().await;
        Ok(())
    }

    #[test]
    fn wipe_retries_immediately_while_conflicts_and_failures_wait() {
        let mut queue = Lookat::default();
        let now = 17;
        for (id, error) in [
            (1, CheckConflict::new(ConflictCause::Jobs).into()),
            (2, CheckConflict::new(ConflictCause::Wipe).into()),
            (3, anyhow::anyhow!("storage unavailable")),
            (4, CheckConflict::new(ConflictCause::Snapshot).into()),
        ] {
            CheckRetry::for_error(&error)
                .expect("check failure should be retried")
                .enqueue(&mut queue, id, now);
        }
        assert_eq!(queue.len(Priority::Med), 4);
        assert_eq!(queue.pop(now), Some(2));
        assert_eq!(queue.pop(now + 1), None);
        assert_eq!(queue.pop(now + 2), Some(1));
        assert_eq!(queue.pop(now + 2), Some(4));
        assert_eq!(queue.pop(now + 14), None);
        assert_eq!(queue.pop(now + 15), Some(3));
        assert!(CheckRetry::for_error(&BuildError::Fenced.into()).is_none());
    }

    #[test]
    fn degraded_commit_requeues_immediately_and_coalesces_with_import_event() {
        let mut queue = Lookat::default();
        let mut conflicts = ConflictStreaks::new();
        let id = 1;
        complete_check(
            &mut queue,
            &mut conflicts,
            id,
            format_args!("Project/standard/x86_64"),
            &BTreeSet::from([ConflictCause::Generation]),
        );
        assert_eq!(queue.len(Priority::Med), 1);
        queue.push(id, Priority::Med);
        assert_eq!(queue.pop(0), Some(id));
        assert_eq!(queue.pop(0), None);

        complete_check(
            &mut queue,
            &mut conflicts,
            id,
            format_args!("Project/standard/x86_64"),
            &BTreeSet::new(),
        );
        assert_eq!(queue.pop(0), None);
    }

    #[tokio::test]
    async fn settling_the_attempt_persists_the_source_and_meta_guard_for_recovery() {
        let test = TestDb::start().await;
        let fixture = Fixture::new(test.db()).await;
        let pool = test.db().pool();
        let mut tx = pool.begin().await.expect("begin initial write");
        let exhausted = fixture.job(&mut tx, "exhausted").await;
        let runnable = fixture.job(&mut tx, "runnable").await;
        sqlx::query("UPDATE build_jobs SET attempt = max_attempts WHERE id = $1")
            .bind(exhausted.get())
            .execute(&mut *tx)
            .await
            .expect("force an exhausted attempt in the fixture");
        let digest = meta_md5(META);
        let mut previous = empty_dirty_state();
        previous.lastcheck = Some(json!({"jobs": {"exhausted": digest}}));
        PgPrpaState
            .store_if_changed(&mut tx, &fixture.epoch, &fixture.target, &previous)
            .await
            .expect("persist the current job's metadata checkpoint");
        tx.commit().await.expect("commit seeded jobs");

        let mut state = ArchState::default();
        let mut conn = pool.acquire().await.expect("load initial state");
        state
            .reload(&mut conn, &fixture.epoch.arch)
            .await
            .expect("load target");
        drop(conn);
        let mut queue = Lookat::default();
        settle_exhausted(pool, &fixture.epoch, &mut state, &mut queue)
            .await
            .expect("settle exhausted attempt");
        assert_eq!(queue.pop(0), Some(fixture.target.repository_id));
        drop(state);

        let mut conn = pool.acquire().await.expect("recover scheduler state");
        let mut recovered = ArchState::default();
        recovered
            .reload(&mut conn, &fixture.epoch.arch)
            .await
            .expect("reload durable state");
        let snapshot = recovered
            .state(fixture.target.repository_id)
            .expect("persisted exhausted state");
        let pkg: MultibuildName = "exhausted".parse().expect("valid package");
        let guard =
            &snapshot.lastcheck.as_ref().expect("durable checkpoint")["exhausted"]["exhausted"];
        assert_eq!(guard["job"], json!(exhausted));
        assert_eq!(guard["srcmd5"], SRCMD5);
        assert_eq!(guard["meta_md5"], digest.as_str());
        assert_eq!(guard["binary"], "rpm");
        assert_eq!(snapshot.packstatus.packages[&pkg].code, PackageCode::Failed);
        let failed = PgBuildJobs
            .locate(&mut conn, exhausted)
            .await
            .expect("load exhausted job")
            .expect("job exists");
        let pending = PgBuildJobs
            .locate(&mut conn, runnable)
            .await
            .expect("load runnable job")
            .expect("job exists");
        assert_eq!(failed.state, BuildJobState::Failed);
        assert_eq!(pending.state, BuildJobState::Scheduled);
        drop(conn);
        drop(fixture);
        test.close().await;
    }
}
