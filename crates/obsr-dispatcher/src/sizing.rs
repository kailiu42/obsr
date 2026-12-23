//! Static accounting and shadow quotes for the existing slot-based dispatcher.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Context;
use obsr_config::components::SizingSettings;
use obsr_db::build::{
    BuildError,
    jobs::{PgBuildJobs, PricedCandidate},
    profiles,
    workers::WorkerHello,
};
use obsr_model::types::{
    ExecutionClass, GrantRecord, ResourceGrant, ResourceProfile, ResourceVector, SizingMode,
};
use obsr_sizing::{ClusterLoad, ColdStart, MODEL_VERSION, PriceInput, SizingParams, price};
use serde_json::{Value, json};
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::{Gateway, maintenance, matching};

const LOAD_INTERVAL: Duration = Duration::from_secs(10);
const LOAD_MAX_AGE: Duration = Duration::from_secs(20);
const MEDIANS_INTERVAL: Duration = Duration::from_secs(300);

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
}

pub(crate) struct Sizing {
    pub(crate) params: SizingParams,
    cache: RwLock<Cache>,
}

impl Sizing {
    pub(crate) fn new(settings: &mut SizingSettings) -> anyhow::Result<Self> {
        let params = serde_json::from_value(Value::Object(std::mem::take(&mut settings.params)))
            .context("invalid dispatcher.sizing.params")?;
        for (pool, settings) in &settings.pools {
            if settings.mode == SizingMode::Enforce {
                tracing::warn!(%pool, "sizing enforcement is not enabled; using shadow");
            }
        }
        Ok(Self {
            params,
            cache: RwLock::default(),
        })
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

        let worker_capacity = worker.effective_capacity().unwrap_or(actual.charged);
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
        let proposed = price(
            PriceInput {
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
                retry_jobs_cap: None,
            },
            &self.params,
        );
        if proposed.is_dispatchable() {
            let mut decision = proposed.decision;
            decision.inputs["prediction"] = json!({
                "memory_bytes": proposed.prediction.memory_bytes,
                "disk_bytes": proposed.prediction.disk_bytes,
                "duration_ms": proposed.prediction.duration_ms,
            });
            record.shadow = Some(proposed.grant);
            record.decision = Some(decision);
        }
        record
    }
}

pub(crate) fn mode(settings: &SizingSettings, pool: &str) -> SizingMode {
    match settings.mode_for_pool(pool) {
        SizingMode::Off => SizingMode::Off,
        SizingMode::Shadow | SizingMode::Enforce => SizingMode::Shadow,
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

pub(crate) async fn refresh(g: Gateway) {
    let mut load = time::interval(LOAD_INTERVAL);
    load.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut medians = time::interval(MEDIANS_INTERVAL);
    medians.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // A slow full-profile scan must not hold up the cheap load snapshots.
    tokio::select! {
        biased;
        () = g.0.shutdown.cancelled() => {}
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
    let Some(workers) = maintenance::online_workers(g).await? else {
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
