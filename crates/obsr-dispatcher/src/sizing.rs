//! Pool rollout, dispatch quotes, and snapshots used by failure recovery.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Context;
use obsr_config::components::{SizingDimension, SizingSettings};
use obsr_db::build::{
    BuildError,
    jobs::{PgBuildJobs, PricedCandidate},
    profiles, sizing_pools,
    workers::WorkerHello,
};
use obsr_model::types::{
    EffectivePolicy, ExecutionClass, GrantRecord, ResourceGrant, ResourceProfile, ResourceVector,
    SizingMode,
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

use crate::{Gateway, maintenance, matching, wakeup::Hint};

const LOAD_INTERVAL: Duration = Duration::from_secs(10);
const LOAD_MAX_AGE: Duration = Duration::from_secs(20);
const MEDIANS_INTERVAL: Duration = Duration::from_secs(300);
const POOL_STATE_MAX_AGE: Duration = Duration::from_secs(30);

type RecipeMedians = BTreeMap<String, ResourceProfile>;

#[derive(Clone, Copy)]
struct Load {
    cluster: ClusterLoad,
    max_tail: u64,
}

#[derive(Default)]
pub(crate) struct Snapshot {
    load: Option<Load>,
    medians: Option<Arc<RecipeMedians>>,
}

#[derive(Default)]
struct Cache {
    load: Option<(Instant, Load)>,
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

    pub(crate) fn snapshot(&self, mode: SizingMode) -> Snapshot {
        if mode == SizingMode::Off {
            return Snapshot::default();
        }
        let cache = self.cache.read().expect("sizing cache poisoned");
        Snapshot {
            load: cache
                .load
                .filter(|(at, _)| at.elapsed() <= LOAD_MAX_AGE)
                .map(|(_, load)| load),
            medians: cache.medians.clone(),
        }
    }

    pub(crate) fn grant(
        &self,
        candidate: &PricedCandidate,
        worker: &WorkerHello,
        mode: SizingMode,
        dimensions: RetryDimensions,
        snapshot: &Snapshot,
    ) -> GrantRecord {
        let actual = static_grant(&self.params, worker, candidate.recipe_max_jobs);
        let recipe = candidate.recipe_type.as_deref().unwrap_or("unknown");
        let mut record = GrantRecord {
            attempt: 0, // Stamped by the claim transaction.
            pool: worker.pool.clone(),
            mode,
            actual,
            shadow: None,
            decision: None,
            recipe_type: recipe.to_owned(),
            execution_class: matching::execution_class(worker),
        };
        if mode == SizingMode::Off {
            return record;
        }

        let advertised = worker.effective_capacity();
        let worker_capacity = advertised.unwrap_or(actual.charged);
        let tail = candidate.tail_seconds.unwrap_or(0);
        let load = snapshot.load.unwrap_or(Load {
            cluster: ClusterLoad {
                cpu_pressure: 0.0,
                memory_pressure: 0.0,
                capacity: worker_capacity,
            },
            max_tail: tail,
        });
        let recipe_median = snapshot
            .medians
            .as_ref()
            .and_then(|medians| medians.get(recipe));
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
        let max_tail = load.max_tail.max(tail);
        let input = PriceInput {
            job_id: candidate.id.get(),
            profile: candidate.profile.as_ref(),
            cold_start: ColdStart {
                same_package: candidate.sibling_profile.as_ref(),
                readable_source: None,
                recipe_median,
            },
            versrel: Some(&candidate.versrel),
            load: load.cluster,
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
        record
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
        } => {}
        () = async {
            loop {
                load.tick().await;
                if let Err(error) = refresh_load(&g).await {
                    tracing::warn!(%error, "could not refresh sizing load");
                }
            }
        } => {}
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
    let workers = maintenance::online_workers(g).await?;
    g.0.sizing
        .cache
        .write()
        .expect("sizing cache poisoned")
        .workers = workers.map(|workers| (Instant::now(), workers.into()));
    let Some(workers) = g.0.sizing.online_workers() else {
        return Ok(());
    };
    let mut conn = g.0.db.pool().acquire().await?;
    let stats = PgBuildJobs.queue_stats(&mut conn).await?;
    let grants = PgBuildJobs.active_grants(&mut conn).await?;
    let mut capacity = ResourceVector::default();
    for resources in workers.iter().filter_map(WorkerHello::effective_capacity) {
        capacity.cpu_millis = capacity.cpu_millis.saturating_add(resources.cpu_millis);
        capacity.memory_bytes = capacity.memory_bytes.saturating_add(resources.memory_bytes);
        capacity.disk_bytes = capacity.disk_bytes.saturating_add(resources.disk_bytes);
    }
    let (baseline, _) = g.0.sizing.params.static_defaults();
    let mut cpu = stats.scheduled_jobs as f64 * baseline.cpu_millis as f64;
    let mut memory = stats.scheduled_jobs as f64 * baseline.memory_bytes as f64;
    for grant in grants {
        if let Some(charge) = grant.charged {
            cpu += charge.cpu_millis as f64;
            memory += charge.memory_bytes as f64;
        }
    }
    g.0.sizing
        .cache
        .write()
        .expect("sizing cache poisoned")
        .load = Some((
        Instant::now(),
        Load {
            cluster: ClusterLoad {
                cpu_pressure: ratio(cpu, capacity.cpu_millis),
                memory_pressure: ratio(memory, capacity.memory_bytes),
                capacity,
            },
            max_tail: stats.max_tail_seconds.unwrap_or(0),
        },
    ));
    Ok(())
}

fn ratio(demand: f64, capacity: u64) -> f64 {
    if capacity == 0 {
        0.0
    } else {
        demand / capacity as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_sizing_configuration_before_starting() {
        let mut settings = SizingSettings::default();
        settings.params.insert("default_jobs".into(), json!(0));
        assert!(Sizing::new(&mut settings).is_err());
    }
}
