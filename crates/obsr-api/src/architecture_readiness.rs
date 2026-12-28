//! Deployment inventory and build readiness, independent of site settings.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    future::Future,
    time::Duration,
};

use obsr_backend::{WorkerComponent, WorkerComponentStatus};
use obsr_db::{
    build::workers::{PgWorkers, Worker, WorkerRepository, component_registrations},
    redis::{DaemonKind, DaemonState, DaemonStatus, RedisOp, best_effort},
};
use obsr_model::{types::Arch, xml::WorkerStatus};
use serde::Serialize;
use tokio::time::{Instant, timeout_at};
use utoipa::ToSchema;

use crate::app::AppState;

pub(crate) fn status_deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

async fn worker_components(state: &AppState, deadline: Instant) -> Option<Vec<WorkerComponent>> {
    let backend = state.worker_components.as_deref()?;
    timeout_at(deadline, backend.worker_components())
        .await
        .ok()?
        .ok()
}

async fn daemon_snapshot(state: &AppState) -> Option<Vec<DaemonStatus>> {
    match &state.redis {
        Some(redis) => best_effort(RedisOp::DaemonSnapshot, redis.daemon_snapshot().await),
        None => Some(Vec::new()),
    }
}

fn schedulers(daemons: &[DaemonStatus]) -> impl Iterator<Item = (&Arch, &DaemonStatus)> {
    daemons
        .iter()
        .filter(|daemon| daemon.kind == DaemonKind::Scheduler)
        .filter_map(|daemon| Some((daemon.arch.as_ref()?, daemon)))
}

/// An architecture remains configured during a heartbeat outage or restart.
pub(crate) async fn scheduler_arches(state: &AppState) -> Vec<Arch> {
    let daemons = daemon_snapshot(state).await.unwrap_or_default();
    state
        .scheduler_arches
        .iter()
        .chain(schedulers(&daemons).map(|(arch, _)| arch))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect()
}

pub(crate) struct Inventory {
    daemons: Option<Vec<DaemonStatus>>,
    workers: Option<Vec<RegisteredWorker>>,
}

struct RegisteredWorker {
    worker: Worker,
    fence: RegistrationFence,
}

enum RegistrationFence {
    Uncertain,
    Legacy,
    Current,
}

type Generations = HashMap<String, Option<i64>>;

async fn worker_generations(state: &AppState) -> Option<Generations> {
    let mut connection = state.pool.acquire().await.ok()?;
    Some(
        component_registrations(&mut connection)
            .await
            .ok()?
            .into_iter()
            .map(|row| (row.worker_id, row.generation))
            .collect(),
    )
}

async fn registered_workers(
    state: &AppState,
    before: Option<&Generations>,
) -> Option<Vec<RegisteredWorker>> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .ok()?;
    // Both queries have the same worker rows in worker ID order.
    let workers = PgWorkers.list(&mut tx).await.ok()?;
    let registrations = component_registrations(&mut tx).await.ok()?;
    tx.commit().await.ok()?;
    Some(
        workers
            .into_iter()
            .zip(registrations)
            .map(|(worker, row)| {
                let fence = match before.and_then(|before| before.get(&row.worker_id)) {
                    Some(previous) if *previous == row.generation => match row.generation {
                        Some(_) => RegistrationFence::Current,
                        None => RegistrationFence::Legacy,
                    },
                    _ => RegistrationFence::Uncertain,
                };
                RegisteredWorker { worker, fence }
            })
            .collect(),
    )
}

pub(crate) async fn observe<T>(
    state: &AppState,
    deadline: Instant,
    activity: impl Future<Output = T>,
) -> (Inventory, Option<Vec<WorkerComponent>>, T) {
    let (daemons, (workers, components, activity)) =
        tokio::join!(timeout_at(deadline, daemon_snapshot(state)), async {
            // Bracket both status reads: neither exposes its registration
            // generation. Never hold a database transaction across these reads.
            let before = timeout_at(deadline, worker_generations(state))
                .await
                .ok()
                .flatten();
            let (components, activity) = tokio::join!(worker_components(state, deadline), activity);
            let workers = timeout_at(deadline, registered_workers(state, before.as_ref()))
                .await
                .ok()
                .flatten();
            (workers, components, activity)
        },);
    (
        Inventory {
            daemons: daemons.ok().flatten(),
            workers,
        },
        components,
        activity,
    )
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ArchitectureReadiness {
    #[schema(value_type = String)]
    pub(crate) arch: Arch,
    scheduler_state: SchedulerState,
    workers: ArchitectureWorkerCounts,
    readiness: Readiness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum SchedulerState {
    /// No deployment configuration or heartbeat registration.
    Missing,
    /// Configured or previously registered, but no live instances.
    Dead,
    Booting,
    Running,
    /// Heartbeat inventory could not be read.
    Unknown,
}

#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum Readiness {
    /// A live scheduler and an online, enabled worker that can build this architecture.
    Ready,
    /// A live scheduler but no online, enabled worker that can build this architecture.
    NoWorkers,
    NoScheduler,
    Offline,
    /// Observations are unavailable or disagree.
    Unknown,
}

#[derive(Debug, Serialize, ToSchema)]
struct ArchitectureWorkerCounts {
    /// Online workers, including busy workers. Null if liveness is unknown.
    #[schema(required)]
    online: Option<usize>,
    /// Online workers that can build this architecture and have a free, accepting slot.
    /// Null if availability could not be established.
    #[schema(required)]
    available: Option<usize>,
    /// Workers with an active assignment targeting this architecture, even if offline.
    /// Null if assignments could not be read.
    #[schema(required)]
    building: Option<usize>,
    /// Registered workers without a live heartbeat. Null if liveness is unknown.
    #[schema(required)]
    offline: Option<usize>,
}

struct Row {
    scheduler: SchedulerState,
    counts: ArchitectureWorkerCounts,
    eligible_online: bool,
    eligible_unknown: bool,
}

impl Row {
    fn new(scheduler: SchedulerState, workers_known: bool, activity_known: bool) -> Self {
        Self {
            scheduler,
            counts: ArchitectureWorkerCounts {
                online: workers_known.then_some(0),
                available: (workers_known && activity_known).then_some(0),
                building: activity_known.then_some(0),
                offline: workers_known.then_some(0),
            },
            eligible_online: false,
            eligible_unknown: !workers_known,
        }
    }

    fn count_worker(&mut self, online: Option<bool>, eligible: bool, idle: bool) {
        match online {
            Some(true) => {
                if let Some(count) = &mut self.counts.online {
                    *count += 1;
                }
                self.eligible_online |= eligible;
                if eligible
                    && idle
                    && let Some(count) = &mut self.counts.available
                {
                    *count += 1;
                }
            }
            Some(false) => {
                if let Some(count) = &mut self.counts.offline {
                    *count += 1;
                }
            }
            None => {
                self.counts.online = None;
                self.counts.offline = None;
                if eligible {
                    self.counts.available = None;
                    self.eligible_unknown = true;
                }
            }
        }
    }

    fn finish(self, arch: Arch) -> ArchitectureReadiness {
        let readiness = match self.scheduler {
            SchedulerState::Missing => Readiness::NoScheduler,
            SchedulerState::Dead => Readiness::Offline,
            SchedulerState::Unknown => Readiness::Unknown,
            SchedulerState::Running | SchedulerState::Booting if self.eligible_online => {
                Readiness::Ready
            }
            SchedulerState::Running | SchedulerState::Booting if self.eligible_unknown => {
                Readiness::Unknown
            }
            SchedulerState::Running | SchedulerState::Booting => Readiness::NoWorkers,
        };
        ArchitectureReadiness {
            arch,
            scheduler_state: self.scheduler,
            workers: self.counts,
            readiness,
        }
    }
}

#[derive(Default)]
struct Activity<'a> {
    idle: Option<&'a Arch>,
    down: Option<&'a Arch>,
    away: Option<&'a Arch>,
}

fn worker_online(
    registration: &RegisteredWorker,
    component: Option<&WorkerComponent>,
    components_known: bool,
    activity: &Activity<'_>,
) -> Option<bool> {
    let legacy = match registration.fence {
        RegistrationFence::Uncertain => return None,
        RegistrationFence::Legacy => true,
        RegistrationFence::Current => false,
    };
    let worker = &registration.worker;
    let hello = &worker.hello;
    if [activity.idle, activity.down, activity.away]
        .into_iter()
        .flatten()
        .any(|arch| arch != &hello.host_arch)
        || activity.idle.is_some() && worker.disabled_at.is_some()
        || activity.away.is_some() && worker.disabled_at.is_none()
        || activity.idle.is_some() && activity.down.is_some()
    {
        return None;
    }
    match component {
        Some(component)
            if component.host_arch == hello.host_arch && component.slots == hello.slots =>
        {
            match component.status {
                WorkerComponentStatus::Online if activity.down.is_none() => Some(true),
                WorkerComponentStatus::Offline if activity.idle.is_none() => Some(false),
                WorkerComponentStatus::Unknown if legacy && activity.idle.is_some() => Some(true),
                _ => None,
            }
        }
        // Only legacy workers can rely on an unversioned idle observation.
        // Down alone is not evidence: the activity reader also reports down
        // when its cache is unavailable.
        None if legacy && !components_known && activity.idle.is_some() => Some(true),
        _ => None,
    }
}

impl Inventory {
    pub(crate) fn summarize(
        &self,
        configured: &[Arch],
        components: Option<&[WorkerComponent]>,
        snapshot: Option<&WorkerStatus>,
    ) -> Option<Vec<ArchitectureReadiness>> {
        let mut rows = BTreeMap::new();
        let scheduler_default = if self.daemons.is_some() {
            SchedulerState::Missing
        } else {
            SchedulerState::Unknown
        };
        let new_row = |scheduler| Row::new(scheduler, self.workers.is_some(), snapshot.is_some());

        for arch in configured {
            let state = if self.daemons.is_some() {
                SchedulerState::Dead
            } else {
                SchedulerState::Unknown
            };
            rows.insert(arch, new_row(state));
        }
        if let Some(daemons) = &self.daemons {
            for (arch, daemon) in schedulers(daemons) {
                let state = if daemon
                    .instances
                    .iter()
                    .any(|instance| instance.state == DaemonState::Running)
                {
                    SchedulerState::Running
                } else if daemon.instances.is_empty() {
                    SchedulerState::Dead
                } else {
                    SchedulerState::Booting
                };
                rows.insert(arch, new_row(state));
            }
        }

        let mut activity: HashMap<&str, Activity<'_>> = HashMap::new();
        if let Some(snapshot) = snapshot {
            for worker in &snapshot.idle {
                activity.entry(&worker.worker_id).or_default().idle = Some(&worker.host_arch);
            }
            for worker in snapshot.down.iter().chain(&snapshot.dead) {
                activity.entry(&worker.worker_id).or_default().down = Some(&worker.host_arch);
            }
            for worker in &snapshot.away {
                activity.entry(&worker.worker_id).or_default().away = Some(&worker.host_arch);
            }
            let assignments: HashSet<_> = snapshot
                .building
                .iter()
                .map(|job| (&job.arch, job.worker_id.as_str()))
                .collect();
            for (arch, _) in assignments {
                let row = rows
                    .entry(arch)
                    .or_insert_with(|| new_row(scheduler_default));
                if let Some(count) = &mut row.counts.building {
                    *count += 1;
                }
            }
        }

        let mut by_id: HashMap<_, _> = components
            .into_iter()
            .flatten()
            .map(|worker| (worker.worker_id.as_str(), worker))
            .collect();
        for registration in self.workers.iter().flatten() {
            let worker = &registration.worker;
            let hello = &worker.hello;
            let observed = activity
                .remove(hello.worker_id.as_str())
                .unwrap_or_default();
            let online = worker_online(
                registration,
                by_id.remove(hello.worker_id.as_str()),
                components.is_some(),
                &observed,
            );
            let enabled = worker.disabled_at.is_none();
            let idle = observed.idle.is_some();
            rows.entry(&hello.host_arch)
                .or_insert_with(|| new_row(scheduler_default))
                .count_worker(
                    online,
                    enabled && hello.build_arches.contains(&hello.host_arch),
                    idle,
                );
            for (i, arch) in hello.build_arches.iter().enumerate() {
                if arch != &hello.host_arch && !hello.build_arches[..i].contains(arch) {
                    rows.entry(arch)
                        .or_insert_with(|| new_row(scheduler_default))
                        .count_worker(online, enabled, idle);
                }
            }
        }
        // Unmatched workers may have registered concurrently. Their target
        // architecture and eligibility are unknown, including on existing rows.
        if !by_id.is_empty() || activity.values().any(|entry| entry.idle.is_some()) {
            for arch in by_id
                .into_values()
                .map(|worker| &worker.host_arch)
                .chain(activity.into_values().filter_map(|entry| entry.idle))
            {
                rows.entry(arch)
                    .or_insert_with(|| new_row(scheduler_default));
            }
            for row in rows.values_mut() {
                row.count_worker(None, true, false);
            }
        }
        if rows.is_empty() && (self.daemons.is_none() || self.workers.is_none()) {
            return None;
        }
        Some(
            rows.into_iter()
                .map(|(arch, row)| row.finish(arch.clone()))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use obsr_model::types::Arch;

    use super::{Inventory, Readiness, Row, SchedulerState};

    #[test]
    fn scheduler_state_and_worker_eligibility_determine_readiness() {
        let arch: Arch = "x86_64".parse().expect("fixture architecture");
        for (scheduler, online, eligible, expected) in [
            (
                SchedulerState::Missing,
                Some(true),
                true,
                Readiness::NoScheduler,
            ),
            (SchedulerState::Dead, Some(true), true, Readiness::Offline),
            (SchedulerState::Booting, Some(true), true, Readiness::Ready),
            (
                SchedulerState::Running,
                Some(true),
                false,
                Readiness::NoWorkers,
            ),
            (
                SchedulerState::Running,
                Some(false),
                true,
                Readiness::NoWorkers,
            ),
            (SchedulerState::Running, None, true, Readiness::Unknown),
            (
                SchedulerState::Unknown,
                Some(true),
                true,
                Readiness::Unknown,
            ),
        ] {
            let mut row = Row::new(scheduler, true, true);
            row.count_worker(online, eligible, false);
            let summary = row.finish(arch.clone());
            assert_eq!(summary.readiness, expected);
            assert_eq!(
                summary.workers.available,
                (online.is_some() || !eligible).then_some(0)
            );
        }
    }

    #[test]
    fn cache_failure_does_not_turn_a_configured_scheduler_into_a_dead_one() {
        let arch: Arch = "x86_64".parse().expect("fixture architecture");
        let inventory = Inventory {
            daemons: None,
            workers: Some(Vec::new()),
        };
        let rows = inventory
            .summarize(std::slice::from_ref(&arch), None, None)
            .expect("configured architecture stays visible");
        let [row] = rows.as_slice() else {
            panic!("expected one configured architecture");
        };
        assert_eq!(row.arch, arch);
        assert_eq!(row.scheduler_state, SchedulerState::Unknown);
        assert_eq!(row.readiness, Readiness::Unknown);
        assert_eq!(row.workers.online, Some(0));
        assert_eq!(row.workers.available, None);
    }
}
