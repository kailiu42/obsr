use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;

use futures_util::{StreamExt, stream};
use obsr_db::build::BuildError;
use obsr_db::build::jobs::{BuildJobRepository, PgBuildJobs};
use obsr_db::build::workers::{PgWorkers, WorkerRepository};
use obsr_db::redis::{Redis, RedisOp, best_effort};
use obsr_model::xml::WorkerStatus;
use obsr_model::xml::worker::{BuildingWorker, IdleWorker, UnavailableWorker, WorkerJobCount};

use crate::{Backend, BackendError};

/// Reads worker availability and scheduled-job counts for the status API.
pub trait WorkerStatusService: Send + Sync {
    /// Reports active assignments, available workers, and waiting jobs.
    ///
    /// Heartbeat presence is best effort: a worker without a heartbeat is
    /// down unless administratively disabled. Assignments come from PostgreSQL
    /// and remain visible until they settle or are reclaimed.
    ///
    /// # Errors
    ///
    /// Returns an error if the build index or worker registry cannot be read.
    fn worker_status(&self) -> impl Future<Output = Result<WorkerStatus, BackendError>> + Send;
}

// Limit concurrent heartbeat reads without serializing Valkey round trips.
const HEARTBEAT_CONCURRENCY: usize = 32;

impl WorkerStatusService for Backend {
    async fn worker_status(&self) -> Result<WorkerStatus, BackendError> {
        let (workers, active, waiting) = {
            let mut conn = self.db.pool().acquire().await.map_err(BuildError::from)?;
            (
                PgWorkers.list(&mut conn).await?,
                PgBuildJobs.active_jobs(&mut conn).await?,
                PgBuildJobs.scheduled_counts(&mut conn).await?,
            )
        };

        let mut busy = HashMap::new();
        for job in &active {
            *busy.entry(job.worker_id.as_str()).or_insert(0) += 1;
        }

        let mut clients = busy.len() as u64;
        let mut status = WorkerStatus::default();
        let redis = self.redis.as_ref();
        let mut workers = pin!(
            stream::iter(workers)
                .map(|worker| async move {
                    let online = worker.disabled_at.is_none()
                        && has_heartbeat(redis, &worker.hello.worker_id).await;
                    (worker, online)
                })
                .buffered(HEARTBEAT_CONCURRENCY)
        );
        while let Some((worker, online)) = workers.next().await {
            let hello = worker.hello;
            if worker.disabled_at.is_some() {
                status.away.push(UnavailableWorker {
                    worker_id: hello.worker_id,
                    host_arch: hello.host_arch,
                });
            } else if !online {
                status.down.push(UnavailableWorker {
                    worker_id: hello.worker_id,
                    host_arch: hello.host_arch,
                });
            } else {
                let assigned = busy.get(hello.worker_id.as_str()).copied().unwrap_or(0);
                if assigned < hello.slots {
                    clients += u64::from(assigned == 0);
                    status.idle.push(IdleWorker {
                        uri: None,
                        worker_id: hello.worker_id,
                        host_arch: hello.host_arch,
                    });
                }
            }
        }
        drop(busy);

        status.clients = Some(clients);
        status.building = active
            .into_iter()
            .map(|job| {
                let (project, repository, arch) = job.prpa.into_parts();
                let start = job.started_at.unwrap_or(job.dispatched_at).unix_timestamp();
                BuildingWorker {
                    uri: None,
                    worker_id: job.worker_id,
                    host_arch: job.host_arch,
                    project: project.into(),
                    repository: repository.into(),
                    package: job.package_name.into(),
                    arch,
                    start_time: u64::try_from(start).unwrap_or_default(),
                    hidden: false,
                }
            })
            .collect();
        status.waiting = waiting
            .into_iter()
            .map(|(arch, jobs)| WorkerJobCount { arch, jobs })
            .collect();
        Ok(status)
    }
}

async fn has_heartbeat(redis: Option<&Redis>, worker_id: &str) -> bool {
    match redis {
        Some(redis) => best_effort(RedisOp::Heartbeat, redis.heartbeat(worker_id).await)
            .flatten()
            .is_some(),
        None => false,
    }
}
