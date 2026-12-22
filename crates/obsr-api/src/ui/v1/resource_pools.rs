//! Live capacity and outstanding build charges, aggregated by worker pool.

use std::collections::{BTreeMap, HashMap};

use axum::{Extension, Json, extract::State};
use obsr_backend::BackendErrorKind;
use obsr_db::build::{
    jobs::{PgBuildJobs, WorkerGrants},
    workers::{PgWorkers, Worker, WorkerHello, WorkerRepository},
};
use obsr_model::{types::ResourceVector, xml::WorkerStatus};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    instance::{WorkerPresence, worker_presence},
    resources::Charge,
};
use crate::{
    app::AppState,
    auth::Principal,
    build::BuildReadError,
    error::ApiError,
    ui::{UiError, problem::Problem},
};

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_resource_pools))
}

#[derive(Debug, Serialize, ToSchema)]
struct ResourcePools {
    /// All registered pools, sorted by name.
    pools: Vec<ResourcePool>,
}

#[derive(Debug, Serialize, ToSchema)]
struct ResourcePool {
    pool: String,
    online: OnlineResources,
    /// Includes down, dead, away and administratively disabled workers.
    offline: OfflineResources,
}

#[derive(Debug, Serialize, ToSchema)]
struct OnlineResources {
    workers: usize,
    workers_without_capacity: usize,
    /// Sum of known online capacity, null when none is known.
    #[schema(required)]
    capacity: Option<Charge>,
    in_flight: InFlight,
    /// Charge divided by capacity. Null if either total is incomplete or capacity is absent.
    #[schema(required)]
    utilization: Option<ResourceRatios>,
}

#[derive(Debug, Serialize, ToSchema)]
struct OfflineResources {
    workers: usize,
    in_flight: InFlight,
}

#[derive(Debug, Serialize, ToSchema)]
struct InFlight {
    /// Sum of known charges. Null if every active job is unpriced; zero if idle.
    #[schema(required)]
    charged: Option<Charge>,
    priced_jobs: u64,
    unpriced_jobs: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub(super) struct ResourceRatios {
    /// Null when the CPU denominator is zero.
    #[schema(required)]
    cpu: Option<f64>,
    /// Null when the memory denominator is zero.
    #[schema(required)]
    memory: Option<f64>,
    /// Null when the disk denominator is zero.
    #[schema(required)]
    disk: Option<f64>,
}

impl ResourceRatios {
    pub(super) fn between(numerator: ResourceVector, denominator: ResourceVector) -> Self {
        fn ratio(numerator: u64, denominator: u64) -> Option<f64> {
            (denominator != 0).then(|| numerator as f64 / denominator as f64)
        }

        Self {
            cpu: ratio(numerator.cpu_millis, denominator.cpu_millis),
            memory: ratio(numerator.memory_bytes, denominator.memory_bytes),
            disk: ratio(numerator.disk_bytes, denominator.disk_bytes),
        }
    }
}

/// Read online capacity and outstanding charges per worker pool as an administrator.
#[utoipa::path(
    get, path = "/ui-api/v1/resource-pools", operation_id = "getResourcePools",
    security(("sessionCookie" = [])),
    responses(
        (status = 200, body = ResourcePools),
        (status = 401, description = "Authentication required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Worker status unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_resource_pools(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<ResourcePools>, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    // The status reader can acquire its own connection from this same pool.
    let snapshot = state
        .workers
        .as_deref()
        .ok_or(BuildReadError::Kind(BackendErrorKind::Unavailable))?
        .worker_status()
        .await?;
    let (grants, workers) = {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        // A worker has to be registered before it can receive an assignment.
        let grants = PgBuildJobs
            .active_grants(&mut conn)
            .await
            .map_err(ApiError::internal)?;
        let workers = PgWorkers
            .list(&mut conn)
            .await
            .map_err(ApiError::internal)?;
        (grants, workers)
    };
    Ok(Json(summarize_pools(workers, &snapshot, &grants)))
}

#[derive(Default)]
struct ChargeTotals {
    charged: ResourceVector,
    priced_jobs: u64,
    unpriced_jobs: u64,
}

impl ChargeTotals {
    fn add(&mut self, grants: &WorkerGrants) {
        if let Some(charged) = grants.charged {
            add_resources(&mut self.charged, charged);
        }
        self.priced_jobs = self.priced_jobs.saturating_add(grants.priced_jobs);
        self.unpriced_jobs = self.unpriced_jobs.saturating_add(grants.unpriced_jobs);
    }

    fn finish(self) -> InFlight {
        InFlight {
            charged: (self.priced_jobs > 0 || self.unpriced_jobs == 0).then(|| self.charged.into()),
            priced_jobs: self.priced_jobs,
            unpriced_jobs: self.unpriced_jobs,
        }
    }
}

#[derive(Default)]
struct PoolTotals {
    online: usize,
    offline: usize,
    workers_without_capacity: usize,
    capacity: ResourceVector,
    online_charges: ChargeTotals,
    offline_charges: ChargeTotals,
}

impl PoolTotals {
    fn finish(self, pool: String) -> ResourcePool {
        let utilization = (self.online > 0
            && self.workers_without_capacity == 0
            && self.online_charges.unpriced_jobs == 0)
            .then(|| ResourceRatios::between(self.online_charges.charged, self.capacity));
        ResourcePool {
            pool,
            online: OnlineResources {
                workers: self.online,
                workers_without_capacity: self.workers_without_capacity,
                capacity: (self.online > self.workers_without_capacity)
                    .then(|| self.capacity.into()),
                in_flight: self.online_charges.finish(),
                utilization,
            },
            offline: OfflineResources {
                workers: self.offline,
                in_flight: self.offline_charges.finish(),
            },
        }
    }
}

fn summarize_pools(
    workers: Vec<Worker>,
    snapshot: &WorkerStatus,
    grants: &[WorkerGrants],
) -> ResourcePools {
    let presence = worker_presence(snapshot);
    let grants: HashMap<_, _> = grants
        .iter()
        .map(|grant| (grant.worker_id.as_str(), grant))
        .collect();
    let mut pools = BTreeMap::<_, PoolTotals>::new();
    for Worker {
        mut hello,
        disabled_at,
        ..
    } in workers
    {
        let pool = pools.entry(std::mem::take(&mut hello.pool)).or_default();
        let online = disabled_at.is_none()
            && presence
                .get(hello.worker_id.as_str())
                .is_some_and(WorkerPresence::is_online);
        let charges = if online {
            pool.online += 1;
            if let Some(capacity) = worker_capacity(&hello) {
                add_resources(&mut pool.capacity, capacity);
            } else {
                pool.workers_without_capacity += 1;
            }
            &mut pool.online_charges
        } else {
            pool.offline += 1;
            &mut pool.offline_charges
        };
        if let Some(grants) = grants.get(hello.worker_id.as_str()) {
            charges.add(grants);
        }
    }
    ResourcePools {
        pools: pools
            .into_iter()
            .map(|(pool, totals)| totals.finish(pool))
            .collect(),
    }
}

fn worker_capacity(worker: &WorkerHello) -> Option<ResourceVector> {
    let hardware = worker.hardware.as_ref()?;
    // KVM reports guest RAM/disk per slot; podman reports host-wide capacity.
    let scale = match worker.sandbox.as_str() {
        "kvm" => u64::from(worker.slots),
        "podman" => 1,
        _ => return None,
    };
    let cpu_millis = u64::from(hardware.processors) * 1_000;
    let memory_bytes = hardware.memory.saturating_mul(scale);
    let disk_bytes = hardware.disk.saturating_mul(scale);
    (cpu_millis != 0 && memory_bytes != 0 && disk_bytes != 0).then_some(ResourceVector {
        cpu_millis,
        memory_bytes,
        disk_bytes,
    })
}

fn add_resources(total: &mut ResourceVector, resources: ResourceVector) {
    total.cpu_millis = total.cpu_millis.saturating_add(resources.cpu_millis);
    total.memory_bytes = total.memory_bytes.saturating_add(resources.memory_bytes);
    total.disk_bytes = total.disk_bytes.saturating_add(resources.disk_bytes);
}

#[cfg(test)]
mod tests {
    use obsr_db::build::workers::WorkerHardware;

    use super::*;

    fn hello(sandbox: &str, hardware: Option<WorkerHardware>) -> WorkerHello {
        WorkerHello {
            worker_id: "worker".into(),
            pool: "pool".into(),
            host_arch: "x86_64".parse().unwrap(),
            build_arches: vec![],
            hardware,
            sandbox: sandbox.into(),
            host_labels: vec![],
            linux: None,
            worker_version: String::new(),
            protocol_revision: 1,
            slots: 3,
        }
    }

    #[test]
    fn capacity_scales_guest_resources_but_not_host_resources() {
        let hardware = WorkerHardware {
            processors: 8,
            memory: u64::MAX,
            disk: 1_024,
            ..WorkerHardware::default()
        };
        let guest = worker_capacity(&hello("kvm", Some(hardware.clone()))).unwrap();
        let host = worker_capacity(&hello("podman", Some(hardware))).unwrap();
        assert_eq!(
            (guest.cpu_millis, guest.memory_bytes, guest.disk_bytes),
            (8_000, u64::MAX, 3_072)
        );
        assert_eq!(
            (host.cpu_millis, host.memory_bytes, host.disk_bytes),
            (8_000, u64::MAX, 1_024)
        );
        let mut pool = guest;
        add_resources(&mut pool, host);
        assert_eq!(pool.memory_bytes, u64::MAX);
    }

    #[test]
    fn capacity_is_unknown_without_all_dimensions_and_a_supported_sandbox() {
        let complete = WorkerHardware {
            processors: 8,
            memory: 2_048,
            disk: 1_024,
            ..WorkerHardware::default()
        };
        assert!(worker_capacity(&hello("podman", None)).is_none());
        assert!(worker_capacity(&hello("other", Some(complete.clone()))).is_none());
        for hardware in [
            WorkerHardware {
                processors: 0,
                ..complete.clone()
            },
            WorkerHardware {
                memory: 0,
                ..complete.clone()
            },
            WorkerHardware {
                disk: 0,
                ..complete
            },
        ] {
            assert!(worker_capacity(&hello("kvm", Some(hardware))).is_none());
        }
    }
}
