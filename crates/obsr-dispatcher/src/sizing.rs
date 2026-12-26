//! Pool rollout, dispatch quotes, and snapshots used by failure recovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Context;
use obsr_config::components::{SizingDimension, SizingSettings};
use obsr_db::build::{
    BuildError,
    jobs::{BuildJobRepository, PgBuildJobs, PricedCandidate},
    profiles, sizing_pools,
    workers::WorkerHello,
};
use obsr_model::types::{
    Arch, EffectivePolicy, ExecutionClass, GrantRecord, ResourceGrant, ResourceProfile,
    ResourceVector, SizingMode,
};
use obsr_sizing::{
    ClusterLoad, ColdStart, MODEL_VERSION, PriceInput, PricedGrant, RetryDimensions, SizingParams,
    price,
};
use serde_json::{Value, json};
use tokio::{
    sync::Mutex,
    time::{self, Instant, MissedTickBehavior},
};

use crate::{Gateway, lease, maintenance, matching, wakeup::Hint};

const LOAD_INTERVAL: Duration = Duration::from_secs(10);
const LOAD_MAX_AGE: Duration = Duration::from_secs(20);
const MEDIANS_INTERVAL: Duration = Duration::from_secs(300);
const POOL_STATE_MAX_AGE: Duration = Duration::from_secs(30);

type RecipeMedians = BTreeMap<String, ResourceProfile>;

#[derive(Debug, Default, Clone, Copy)]
struct ArchLoad {
    capacity: ResourceVector,
    active: ResourceVector,
    scheduled_jobs: u64,
    competing_jobs: u64,
    incomplete: bool,
}

impl ArchLoad {
    fn cluster(self, page_jobs: u64, baseline: ResourceVector) -> Option<ClusterLoad> {
        if self.capacity.cpu_millis == 0 {
            return None;
        }
        if self.incomplete {
            return Some(neutral_load(self.capacity));
        }
        let pending = self
            .scheduled_jobs
            .max(page_jobs)
            .saturating_add(self.competing_jobs) as f64;
        let pressure = |active, baseline, capacity| {
            (active as f64 + pending * baseline as f64) / capacity as f64
        };
        Some(ClusterLoad {
            cpu_pressure: pressure(
                self.active.cpu_millis,
                baseline.cpu_millis,
                self.capacity.cpu_millis,
            ),
            memory_pressure: pressure(
                self.active.memory_bytes,
                baseline.memory_bytes,
                self.capacity.memory_bytes,
            ),
            capacity: self.capacity,
        })
    }
}

fn neutral_load(capacity: ResourceVector) -> ClusterLoad {
    ClusterLoad {
        cpu_pressure: 1.0,
        memory_pressure: 1.0,
        capacity,
    }
}

#[derive(Default)]
pub(crate) struct Snapshot {
    mode: SizingMode,
    load: Option<ArchLoad>,
    medians: Option<Arc<RecipeMedians>>,
}

#[derive(Default)]
pub(crate) struct PageSnapshot<'a> {
    cluster: Option<ClusterLoad>,
    max_tail: u64,
    medians: Option<&'a RecipeMedians>,
}

impl PageSnapshot<'_> {
    fn load(&self, worker_capacity: ResourceVector) -> ClusterLoad {
        self.cluster
            .unwrap_or_else(|| neutral_load(worker_capacity))
    }
}

impl Snapshot {
    pub(crate) fn for_page(
        &self,
        candidates: &[PricedCandidate],
        params: &SizingParams,
    ) -> PageSnapshot<'_> {
        self.for_candidates(candidates.iter(), params)
    }

    pub(crate) fn for_candidates<'a, P: 'a>(
        &self,
        candidates: impl ExactSizeIterator<Item = &'a PricedCandidate<P>>,
        params: &SizingParams,
    ) -> PageSnapshot<'_> {
        if self.mode == SizingMode::Off {
            return PageSnapshot {
                medians: self.medians.as_deref(),
                ..PageSnapshot::default()
            };
        }
        PageSnapshot {
            cluster: self
                .load
                .and_then(|load| load.cluster(candidates.len() as u64, params.static_defaults().0)),
            max_tail: candidates
                .filter_map(|candidate| candidate.tail_seconds)
                .max()
                .unwrap_or(0),
            medians: self.medians.as_deref(),
        }
    }
}

#[derive(Default)]
struct Cache {
    load: Option<(Instant, BTreeMap<Arch, ArchLoad>)>,
    medians: Option<Arc<RecipeMedians>>,
    workers: Option<(Instant, Arc<[WorkerHello]>)>,
    pools: Option<(Instant, BTreeMap<String, bool>)>,
}

pub(crate) struct Sizing {
    pub(crate) params: SizingParams,
    cache: RwLock<Cache>,
    pool_refresh: Mutex<()>,
}

impl Sizing {
    pub(crate) fn new(settings: &mut SizingSettings) -> anyhow::Result<Self> {
        let params = serde_json::from_value(Value::Object(std::mem::take(&mut settings.params)))
            .context("invalid dispatcher.sizing.params")?;
        Ok(Self {
            params,
            cache: RwLock::default(),
            pool_refresh: Mutex::default(),
        })
    }

    pub(crate) fn mode(&self, settings: &SizingSettings, pool: &str, revision: u32) -> SizingMode {
        match settings.mode_for_pool(pool) {
            SizingMode::Enforce
                if revision >= 2
                    && enforcement_enabled(settings, pool)
                    && self
                        .cache
                        .read()
                        .expect("sizing cache poisoned")
                        .pools
                        .as_ref()
                        .is_some_and(|(at, pools)| {
                            at.elapsed() <= POOL_STATE_MAX_AGE && pools.get(pool) == Some(&false)
                        }) =>
            {
                SizingMode::Enforce
            }
            SizingMode::Enforce => SizingMode::Shadow,
            mode => mode,
        }
    }

    pub(crate) fn online_workers(&self) -> Option<Arc<[WorkerHello]>> {
        self.cache
            .read()
            .expect("sizing cache poisoned")
            .workers
            .as_ref()
            .filter(|(at, _)| at.elapsed() <= LOAD_MAX_AGE)
            .map(|(_, workers)| Arc::clone(workers))
    }

    pub(crate) fn snapshot(&self, mode: SizingMode, arch: &Arch, revision: u32) -> Snapshot {
        if mode == SizingMode::Off && revision != 1 {
            return Snapshot::default();
        }
        let cache = self.cache.read().expect("sizing cache poisoned");
        Snapshot {
            mode,
            load: cache
                .load
                .as_ref()
                .filter(|(at, _)| at.elapsed() <= LOAD_MAX_AGE)
                .and_then(|(_, loads)| loads.get(arch).copied()),
            medians: cache.medians.clone(),
        }
    }

    pub(crate) fn quote<P>(
        &self,
        candidate: &PricedCandidate<P>,
        worker: &WorkerHello,
        mode: SizingMode,
        dimensions: RetryDimensions,
        snapshot: &PageSnapshot<'_>,
    ) -> Option<(GrantRecord, Option<u64>)> {
        let actual = static_grant(&self.params, worker, candidate.recipe_max_jobs);
        let recipe = candidate.recipe_type.as_deref().unwrap_or("unknown");
        let record = || GrantRecord {
            attempt: 0, // Stamped by the claim transaction.
            pool: worker.pool.clone(),
            mode,
            actual,
            shadow: None,
            decision: None,
            recipe_type: recipe.to_owned(),
            execution_class: matching::execution_class(worker),
        };
        let legacy = worker.protocol_revision == 1;
        if mode == SizingMode::Off && !legacy {
            return Some((record(), None));
        }
        let advertised = (mode != SizingMode::Off)
            .then(|| worker.effective_capacity())
            .flatten();
        let worker_capacity = advertised.unwrap_or(actual.charged);
        let tail = candidate.tail_seconds.unwrap_or(0);
        let load = snapshot.load(worker_capacity);
        let recipe_median = snapshot.medians.and_then(|medians| medians.get(recipe));
        let mut maxjobs = candidate.recipe_max_jobs;
        if candidate.profile.is_none()
            && candidate.sibling_profile.is_none()
            && recipe_median.is_some()
        {
            let median_cap = self
                .params
                .extrapolated_jobs(self.params.static_defaults().1);
            maxjobs = Some(maxjobs.map_or(median_cap, |value| value.min(median_cap)));
        }
        let max_tail = snapshot.max_tail.max(tail);
        let input = PriceInput {
            job_id: candidate.id.get(),
            profile: candidate.profile.as_ref(),
            cold_start: ColdStart {
                same_package: candidate.sibling_profile.as_ref(),
                readable_source: None,
                recipe_median,
            },
            versrel: Some(&candidate.versrel),
            load,
            worker_capacity,
            policy: &candidate.policy,
            maxjobs,
            tail_seconds: tail,
            max_tail_seconds: max_tail,
            critical: tail > 0 && tail == max_tail,
            resource_floor: candidate.resource_floor.unwrap_or_default(),
            retry_jobs_cap: candidate.retry_jobs_cap,
            fixed_jobs: None,
        };
        if legacy && !self.legacy_fits(candidate, worker, actual, &input) {
            return None;
        }
        let mut record = record();
        if mode == SizingMode::Off {
            return Some((record, None));
        }
        let fallback = advertised
            .filter(|_| mode == SizingMode::Enforce)
            .and_then(|capacity| {
                bounded_static(
                    actual,
                    capacity,
                    &candidate.policy,
                    candidate.retry_jobs_cap,
                )
            });
        let partial = fallback
            .filter(|_| !(dimensions.memory && dimensions.disk && dimensions.jobs))
            .map(|fallback| {
                price(
                    PriceInput {
                        fixed_jobs: (!dimensions.jobs).then_some(fallback.jobs),
                        maxjobs: if dimensions.jobs {
                            input.maxjobs
                        } else {
                            candidate.recipe_max_jobs
                        },
                        worker_capacity: ResourceVector {
                            memory_bytes: if dimensions.memory {
                                worker_capacity.memory_bytes
                            } else {
                                fallback.charged.memory_bytes
                            },
                            disk_bytes: if dimensions.disk {
                                worker_capacity.disk_bytes
                            } else {
                                fallback.charged.disk_bytes
                            },
                            ..worker_capacity
                        },
                        ..input.clone()
                    },
                    &self.params,
                )
            });
        let proposed = price(input, &self.params);
        if let Some(fallback) = fallback {
            let applied = match partial {
                None => proposed,
                Some(partial) => {
                    record.shadow = proposed.is_dispatchable().then_some(proposed.grant);
                    partial
                }
            };
            if applied.is_dispatchable() {
                record.actual = applied.grant;
                if !dimensions.memory {
                    record.actual.charged.memory_bytes = fallback.charged.memory_bytes;
                }
                if !dimensions.disk {
                    record.actual.charged.disk_bytes = fallback.charged.disk_bytes;
                }
                if !dimensions.jobs {
                    record.actual.charged.cpu_millis = fallback
                        .charged
                        .cpu_millis
                        .min(record.actual.cpu_limit_millis);
                }
                record.decision = Some(decision(applied));
            } else {
                record.actual = fallback;
            }
        } else {
            record.mode = SizingMode::Shadow;
            if proposed.is_dispatchable() {
                record.shadow = Some(proposed.grant);
                record.decision = Some(decision(proposed));
            }
        }
        let duration_ms = predicted_duration_ms(&record);
        Some((record, duration_ms))
    }

    fn legacy_fits<P>(
        &self,
        candidate: &PricedCandidate<P>,
        worker: &WorkerHello,
        actual: ResourceGrant,
        input: &PriceInput<'_>,
    ) -> bool {
        let capacity = legacy_capacity(worker, actual);
        if candidate.resource_floor.is_some_and(|floor| {
            !lease::fits(matching::retry_floor(&candidate.policy, floor), capacity)
        }) || candidate
            .retry_jobs_cap
            .is_some_and(|cap| actual.jobs > cap)
        {
            return false;
        }
        let (memory, disk) = if input.profile.is_none()
            && input.cold_start.same_package.is_none()
            && input.cold_start.recipe_median.is_none()
        {
            let baseline = self.params.static_defaults().0;
            (baseline.memory_bytes, baseline.disk_bytes)
        } else {
            // A legacy worker cannot lower its actual -j in response to an
            // adaptive cap. Price that fixed -j, then compare before clipping.
            let priced = price(
                PriceInput {
                    policy: &EffectivePolicy::default(),
                    worker_capacity: ResourceVector {
                        cpu_millis: actual.cpu_limit_millis,
                        ..capacity
                    },
                    maxjobs: candidate.recipe_max_jobs,
                    resource_floor: ResourceVector::default(),
                    retry_jobs_cap: None,
                    fixed_jobs: Some(actual.jobs),
                    ..input.clone()
                },
                &self.params,
            );
            (priced.prediction.memory_bytes, priced.prediction.disk_bytes)
        };
        // OOM evidence raises the demand floor without changing the fitted peak.
        let learned_floor = input
            .profile
            .and_then(|profile| profile.mem_floor)
            .unwrap_or(0);
        memory.max(learned_floor) <= capacity.memory_bytes && disk <= capacity.disk_bytes
    }

    pub(crate) fn legacy_retry_fits(&self, worker: &WorkerHello, floor: ResourceVector) -> bool {
        lease::fits(
            floor,
            legacy_capacity(worker, static_grant(&self.params, worker, None)),
        )
    }
}

fn decision(mut priced: PricedGrant) -> obsr_model::types::SizingDecision {
    priced.decision.inputs["prediction"] = json!({
        "jobs": priced.grant.jobs,
        "memory_bytes": priced.prediction.memory_bytes,
        "disk_bytes": priced.prediction.disk_bytes,
        "duration_ms": priced.prediction.duration_ms,
    });
    priced.decision
}

/// Returns the recorded prediction only if it describes the applied parallelism.
pub(crate) fn predicted_duration_ms(record: &GrantRecord) -> Option<u64> {
    let prediction = &record.decision.as_ref()?.inputs["prediction"];
    if prediction["jobs"].as_u64() != Some(u64::from(record.actual.jobs)) {
        return None;
    }
    prediction["duration_ms"].as_u64().filter(|&ms| ms > 0)
}

pub(crate) fn enforcement_enabled(settings: &SizingSettings, pool: &str) -> bool {
    settings
        .pools
        .get(pool)
        .is_some_and(|config| config.mode == SizingMode::Enforce && !config.enforce.is_empty())
}

pub(crate) fn dimensions(settings: &SizingSettings, pool: &str) -> RetryDimensions {
    let dimensions = settings
        .pools
        .get(pool)
        .map_or(&[][..], |p| p.enforce.as_slice());
    RetryDimensions {
        memory: dimensions.contains(&SizingDimension::Memory),
        disk: dimensions.contains(&SizingDimension::Disk),
        jobs: dimensions.contains(&SizingDimension::Jobs),
    }
}

pub(crate) fn enabled(settings: &SizingSettings) -> bool {
    settings
        .pools
        .values()
        .any(|pool| pool.mode != SizingMode::Off)
}

fn static_grant(
    params: &SizingParams,
    worker: &WorkerHello,
    maxjobs: Option<u32>,
) -> ResourceGrant {
    let (default, default_jobs) = params.static_defaults();
    let hardware = worker.hardware.as_ref();
    let jobs = hardware
        .map(|hw| hw.jobs)
        .filter(|&jobs| jobs > 0)
        .unwrap_or(default_jobs);
    let jobs = jobs.min(maxjobs.unwrap_or(u32::MAX));
    let cpu_limit_millis = u64::from(jobs) * 1_000;
    // The static podman configuration reports host-wide RAM and disk.
    let slots = if matching::execution_class(worker) == ExecutionClass::Container
        && worker.sandbox == "podman"
    {
        u64::from(worker.slots.max(1))
    } else {
        1
    };
    let per_slot = |advertised: u64, fallback| {
        if advertised == 0 {
            fallback
        } else {
            (advertised / slots).max(1)
        }
    };
    let (memory_bytes, disk_bytes) =
        hardware.map_or((default.memory_bytes, default.disk_bytes), |hw| {
            (
                per_slot(hw.memory, default.memory_bytes),
                per_slot(hw.disk, default.disk_bytes),
            )
        });
    ResourceGrant {
        jobs,
        cpu_limit_millis,
        charged: ResourceVector {
            cpu_millis: hardware.map_or(default.cpu_millis.min(cpu_limit_millis), |_| {
                cpu_limit_millis
            }),
            memory_bytes,
            disk_bytes,
        },
    }
}

fn legacy_capacity(worker: &WorkerHello, actual: ResourceGrant) -> ResourceVector {
    let mut capacity = actual.charged;
    if let Some(hw) = &worker.hardware {
        let slots = if worker.sandbox == "podman" {
            u64::from(worker.slots.max(1))
        } else {
            1
        };
        if hw.processors > 0 {
            capacity.cpu_millis = capacity
                .cpu_millis
                .min(u64::from(hw.processors) * 1_000 / slots);
        }
    }
    capacity
}

fn bounded_static(
    static_grant: ResourceGrant,
    capacity: ResourceVector,
    policy: &EffectivePolicy,
    retry_jobs_cap: Option<u32>,
) -> Option<ResourceGrant> {
    let cpu_ceiling = capacity.cpu_millis.min(policy.cap_cpu.unwrap_or(u64::MAX));
    let jobs = static_grant
        .jobs
        .min(policy.max_jobs.unwrap_or(u32::MAX))
        .min(retry_jobs_cap.unwrap_or(u32::MAX))
        .min(u32::try_from((cpu_ceiling / 1_000).max(1)).unwrap_or(u32::MAX));
    let cpu_limit_millis = cpu_ceiling.min(u64::from(jobs) * 1_000);
    let charged = ResourceVector {
        cpu_millis: static_grant.charged.cpu_millis.min(cpu_limit_millis),
        memory_bytes: static_grant
            .charged
            .memory_bytes
            .min(capacity.memory_bytes)
            .min(policy.cap_memory.unwrap_or(u64::MAX)),
        disk_bytes: static_grant
            .charged
            .disk_bytes
            .min(capacity.disk_bytes)
            .min(policy.cap_disk.unwrap_or(u64::MAX)),
    };
    (charged.cpu_millis > 0 && charged.memory_bytes > 0 && charged.disk_bytes > 0).then_some(
        ResourceGrant {
            jobs,
            cpu_limit_millis,
            charged,
        },
    )
}

pub(crate) async fn refresh_pools(g: &Gateway) -> Result<(), BuildError> {
    if !g
        .0
        .settings
        .sizing
        .pools
        .keys()
        .any(|pool| enforcement_enabled(&g.0.settings.sizing, pool))
    {
        return Ok(());
    }
    let _refresh = g.0.sizing.pool_refresh.lock().await;
    let mut conn = g.0.db.pool().acquire().await?;
    let pools = sizing_pools::load(&mut conn).await?;
    let current =
        g.0.settings
            .sizing
            .pools
            .keys()
            .filter(|pool| enforcement_enabled(&g.0.settings.sizing, pool))
            .filter_map(|pool| {
                let index = pools.binary_search_by(|state| state.pool.cmp(pool)).ok();
                let suspended = index.is_some_and(|i| pools[i].suspended_at.is_some());
                metrics::gauge!("obsr_dispatcher_sizing_pool_suspended", "pool" => pool.clone())
                    .set(if suspended { 1.0 } else { 0.0 });
                index.map(|_| (pool.clone(), suspended))
            })
            .collect();
    let mut cache = g.0.sizing.cache.write().expect("sizing cache poisoned");
    let changed = cache
        .pools
        .as_ref()
        .is_none_or(|(at, previous)| at.elapsed() > POOL_STATE_MAX_AGE || previous != &current);
    cache.pools = Some((Instant::now(), current));
    drop(cache);
    if changed {
        g.0.registry.publish(Hint::Resync);
    }
    Ok(())
}

pub(crate) async fn refresh(g: Gateway) {
    let adaptive = enabled(&g.0.settings.sizing);
    let mut load = time::interval(LOAD_INTERVAL);
    load.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pools = time::interval(LOAD_INTERVAL);
    pools.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut medians = time::interval(MEDIANS_INTERVAL);
    medians.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // A slow full-profile scan must not hold up the cheap load snapshots.
    tokio::select! {
        biased;
        () = g.0.shutdown.cancelled() => {}
        () = async {
            loop {
                pools.tick().await;
                if let Err(error) = refresh_pools(&g).await {
                    tracing::warn!(%error, "could not refresh sizing pool state");
                }
            }
        }, if adaptive => {}
        () = async {
            loop {
                load.tick().await;
                if let Err(error) = refresh_load(&g).await {
                    tracing::warn!(%error, "could not refresh sizing load");
                }
            }
        }, if adaptive => {}
        () = async {
            loop {
                medians.tick().await;
                match read_medians(&g).await {
                    Ok(data) => {
                        g.0.sizing.cache.write().expect("sizing cache poisoned").medians =
                            Some(Arc::new(data));
                    }
                    Err(error) => tracing::warn!(%error, "could not refresh sizing recipe medians"),
                }
            }
        } => {}
    }
}

async fn read_medians(g: &Gateway) -> Result<RecipeMedians, BuildError> {
    let mut conn = g.0.db.pool().acquire().await?;
    profiles::recipe_medians(&mut conn, MODEL_VERSION).await
}

async fn refresh_load(g: &Gateway) -> Result<(), BuildError> {
    let at = Instant::now();
    let workers: Option<Arc<[WorkerHello]>> = maintenance::online_workers(g).await?.map(Arc::from);
    {
        let mut cache = g.0.sizing.cache.write().expect("sizing cache poisoned");
        cache.workers = workers.as_ref().map(|workers| (at, Arc::clone(workers)));
        if workers.is_none() {
            cache.load = None;
        }
    }
    let Some(workers) = workers else {
        return Ok(());
    };
    let mut tx =
        g.0.db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
    let scheduled = PgBuildJobs.scheduled_counts(&mut tx).await?;
    let grants = PgBuildJobs.active_grants(&mut tx).await?;
    tx.commit().await?;

    let (baseline, _) = g.0.sizing.params.static_defaults();
    let load = load_by_arch(&workers, &scheduled.into_iter().collect(), |worker_id| {
        // The grant query orders worker IDs by the bytewise "C" collation.
        let Ok(index) = grants.binary_search_by(|grant| grant.worker_id.as_str().cmp(worker_id))
        else {
            return ResourceVector::default();
        };
        let grant = &grants[index];
        let mut active = grant.charged.unwrap_or_default();
        add_resources(
            &mut active,
            ResourceVector {
                cpu_millis: baseline.cpu_millis.saturating_mul(grant.unpriced_jobs),
                memory_bytes: baseline.memory_bytes.saturating_mul(grant.unpriced_jobs),
                disk_bytes: baseline.disk_bytes.saturating_mul(grant.unpriced_jobs),
            },
        );
        active
    });
    g.0.sizing
        .cache
        .write()
        .expect("sizing cache poisoned")
        .load = Some((at, load));
    Ok(())
}

fn load_by_arch(
    workers: &[WorkerHello],
    scheduled: &BTreeMap<Arch, u64>,
    active_demand: impl Fn(&str) -> ResourceVector,
) -> BTreeMap<Arch, ArchLoad> {
    let mut groups: BTreeMap<&Arch, (ArchLoad, BTreeSet<&Arch>)> = BTreeMap::new();
    for worker in workers {
        let capacity = worker.effective_capacity();
        let active = active_demand(&worker.worker_id);
        for (i, arch) in worker.build_arches.iter().enumerate() {
            if worker.build_arches[..i].contains(arch) {
                continue;
            }
            let (load, competitors) = groups.entry(arch).or_default();
            if let Some(capacity) = capacity {
                add_resources(&mut load.capacity, capacity);
            } else {
                load.incomplete = true;
            }
            add_resources(&mut load.active, active);
            // Only direct overlap competes. Count a competing queue once even
            // if several workers support both architectures.
            competitors.extend(worker.build_arches.iter().filter(|other| *other != arch));
        }
    }
    groups
        .into_iter()
        .map(|(arch, (mut load, competitors))| {
            load.scheduled_jobs = scheduled.get(arch).copied().unwrap_or(0);
            load.competing_jobs = competitors
                .iter()
                .filter_map(|arch| scheduled.get(*arch))
                .fold(0_u64, |total, count| total.saturating_add(*count));
            (arch.clone(), load)
        })
        .collect()
}

fn add_resources(total: &mut ResourceVector, resources: ResourceVector) {
    total.cpu_millis = total.cpu_millis.saturating_add(resources.cpu_millis);
    total.memory_bytes = total.memory_bytes.saturating_add(resources.memory_bytes);
    total.disk_bytes = total.disk_bytes.saturating_add(resources.disk_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(id: &str, arches: &[&Arch], capacity: Option<ResourceVector>) -> WorkerHello {
        WorkerHello {
            worker_id: id.into(),
            pool: "test".into(),
            host_arch: arches[0].clone(),
            build_arches: arches.iter().map(|&arch| arch.clone()).collect(),
            capacity,
            hardware: None,
            sandbox: "kvm".into(),
            host_labels: vec![],
            linux: None,
            worker_version: "test".into(),
            protocol_revision: 2,
            slots: 1,
            execution_class: None,
            capabilities: BTreeSet::new(),
        }
    }

    fn resources(units: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: units * 1_000,
            memory_bytes: units << 30,
            disk_bytes: units << 30,
        }
    }

    #[test]
    fn only_workers_and_queues_with_direct_arch_overlap_contribute() -> anyhow::Result<()> {
        let x86 = "x86_64".parse()?;
        let i586 = "i586".parse()?;
        let arm = "aarch64".parse()?;
        let workers = [
            worker("shared", &[&x86, &i586], Some(resources(8))),
            worker("also-shared", &[&x86, &i586], Some(resources(8))),
            worker("arm", &[&arm, &i586], Some(resources(8))),
        ];
        let scheduled = BTreeMap::from([(x86.clone(), 1), (i586, 3), (arm, 80)]);
        let loads = load_by_arch(&workers, &scheduled, |worker_id| match worker_id {
            "shared" => resources(2),
            "arm" => resources(7),
            _ => ResourceVector::default(),
        });
        let cluster = loads[&x86].cluster(1, resources(1));
        assert_eq!(
            cluster,
            Some(ClusterLoad {
                cpu_pressure: 0.375,
                memory_pressure: 0.375,
                capacity: resources(16),
            }),
            "the i586 queue competes once; arm work cannot consume x86 capacity"
        );
        Ok(())
    }

    #[test]
    fn page_backlog_increases_pressure_before_the_next_refresh() {
        let load = ArchLoad {
            capacity: resources(16),
            active: resources(2),
            scheduled_jobs: 4,
            competing_jobs: 2,
            incomplete: false,
        };
        assert_eq!(
            load.cluster(1, resources(1)).map(|load| load.cpu_pressure),
            Some(0.5)
        );
        assert_eq!(
            load.cluster(8, resources(1)).map(|load| load.cpu_pressure),
            Some(0.75),
            "the page replaces a smaller cached queue count without dropping competing work"
        );
    }

    #[test]
    fn missing_and_stale_load_are_neutral() -> anyhow::Result<()> {
        let x86 = "x86_64".parse()?;
        let capacity = resources(8);
        let sizing = Sizing::new(&mut SizingSettings::default())?;
        let load = || {
            sizing
                .snapshot(SizingMode::Enforce, &x86, 2)
                .for_page(&[], &sizing.params)
                .load(capacity)
        };
        let expected = ClusterLoad {
            cpu_pressure: 1.0,
            memory_pressure: 1.0,
            capacity,
        };
        assert_eq!(load(), expected, "the cache has not been populated");

        let workers = [
            worker("known", &[&x86], Some(capacity)),
            worker("unknown", &[&x86], None),
        ];
        let partial = load_by_arch(&workers, &BTreeMap::new(), |_| ResourceVector::default());
        sizing.cache.write().expect("sizing cache poisoned").load = Some((Instant::now(), partial));
        assert_eq!(load(), expected, "some eligible capacity was not reported");

        let complete = load_by_arch(&workers[..1], &BTreeMap::new(), |_| {
            ResourceVector::default()
        });
        sizing.cache.write().expect("sizing cache poisoned").load =
            Some((Instant::now(), complete));
        assert_eq!(
            load().cpu_pressure,
            0.0,
            "a measured idle worker does not get neutral pressure"
        );
        {
            let mut cache = sizing.cache.write().expect("sizing cache poisoned");
            let (at, _) = cache.load.as_mut().expect("just populated");
            *at -= LOAD_MAX_AGE + LOAD_INTERVAL;
        }
        assert_eq!(load(), expected, "the last complete measurement is stale");
        Ok(())
    }

    #[test]
    fn rejects_invalid_sizing_configuration_before_starting() {
        let mut settings = SizingSettings::default();
        settings.params.insert("default_jobs".into(), json!(0));
        assert!(Sizing::new(&mut settings).is_err());
    }
}
