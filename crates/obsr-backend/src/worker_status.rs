use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::pin::pin;

use futures_util::{StreamExt, stream};
use obsr_db::build::BuildError;
use obsr_db::build::jobs::{BuildJobRepository, PgBuildJobs};
use obsr_db::build::workers::{PgWorkers, WorkerRepository, component_registrations};
use obsr_db::redis::{DaemonState, DaemonStatus, Redis, RedisOp, best_effort};
use obsr_model::types::Arch;
use obsr_model::xml::WorkerStatus;
use obsr_model::xml::worker::{
    BuildingWorker, IdleWorker, UnavailableWorker, WorkerBuildAverage, WorkerDaemon,
    WorkerJobCount, WorkerPartition, WorkerQueue,
};
use serde::Deserialize;

use crate::{Backend, BackendError};

/// Reads worker availability, scheduler statistics, and daemon states for the status API.
pub trait WorkerStatusService: Send + Sync {
    /// Reports active assignments, available workers, and daemon and queue status.
    ///
    /// Heartbeat presence is best effort: a worker without a current heartbeat
    /// is down unless administratively disabled. Only workers accepting work
    /// can appear idle. Assignments come from PostgreSQL and remain visible
    /// until they settle or are reclaimed. If the daemon snapshot cannot be
    /// read, the response still contains an empty partition.
    ///
    /// # Errors
    ///
    /// Returns an error if the build index or worker registry cannot be read.
    fn worker_status(&self) -> impl Future<Output = Result<WorkerStatus, BackendError>> + Send;
}

// Bound per-worker Valkey reads while preserving the registry's output order.
const WORKER_STATUS_CONCURRENCY: usize = 32;

#[derive(Deserialize)]
struct HeartbeatReadiness {
    generation: Option<i64>,
    accepting: Option<bool>,
}

#[derive(Deserialize)]
struct CachedReadiness {
    accepting: bool,
}

enum Readiness {
    Down,
    NotAccepting,
    Accepting,
}

impl WorkerStatusService for Backend {
    async fn worker_status(&self) -> Result<WorkerStatus, BackendError> {
        let redis = self.redis.as_ref();
        let (pg, daemons) = tokio::join!(
            async {
                // A re-registration must not pair a new fence with old worker fields.
                let mut tx = self
                    .db
                    .pool()
                    .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .await
                    .map_err(BuildError::from)?;
                let workers = PgWorkers.list(&mut tx).await?;
                let generations: HashMap<_, _> = if redis.is_some() && !workers.is_empty() {
                    component_registrations(&mut tx)
                        .await?
                        .into_iter()
                        .filter_map(|row| Some((row.worker_id, row.generation?)))
                        .collect()
                } else {
                    HashMap::new()
                };
                let active = PgBuildJobs.active_jobs(&mut tx).await?;
                let waiting = PgBuildJobs.scheduled_counts(&mut tx).await?;
                tx.commit().await.map_err(BuildError::from)?;
                Ok::<_, BuildError>((workers, generations, active, waiting))
            },
            daemon_snapshot(redis),
        );
        let (workers, generations, active, waiting) = pg?;

        let mut busy = HashMap::new();
        for job in &active {
            *busy.entry(job.worker_id.as_str()).or_insert(0) += 1;
        }

        let mut status = WorkerStatus::default();
        let mut workers = pin!(
            stream::iter(workers)
                .map(|worker| {
                    let generation = generations.get(&worker.hello.worker_id).copied();
                    async move {
                        let readiness = match redis {
                            Some(redis) if worker.disabled_at.is_none() => {
                                readiness(redis, &worker.hello.worker_id, generation).await
                            }
                            _ => Readiness::Down,
                        };
                        (worker, readiness)
                    }
                })
                .buffered(WORKER_STATUS_CONCURRENCY)
        );
        while let Some((worker, readiness)) = workers.next().await {
            let hello = worker.hello;
            if worker.disabled_at.is_some() {
                status.away.push(UnavailableWorker {
                    worker_id: hello.worker_id,
                    host_arch: hello.host_arch,
                });
            } else {
                match readiness {
                    Readiness::Down => status.down.push(UnavailableWorker {
                        worker_id: hello.worker_id,
                        host_arch: hello.host_arch,
                    }),
                    Readiness::NotAccepting => {}
                    Readiness::Accepting => {
                        let assigned = busy.get(hello.worker_id.as_str()).copied().unwrap_or(0);
                        if assigned < hello.slots {
                            status.idle.push(IdleWorker {
                                uri: None,
                                worker_id: hello.worker_id,
                                host_arch: hello.host_arch,
                            });
                        }
                    }
                }
            }
        }
        drop(busy);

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
        status.clients = Some((status.building.len() + status.idle.len()) as u64);
        add_daemon_status(&mut status, daemons, waiting);
        Ok(status)
    }
}

async fn daemon_snapshot(redis: Option<&Redis>) -> Vec<DaemonStatus> {
    match redis {
        Some(redis) => {
            best_effort(RedisOp::DaemonSnapshot, redis.daemon_snapshot().await).unwrap_or_default()
        }
        None => Vec::new(),
    }
}

fn add_daemon_status(
    status: &mut WorkerStatus,
    daemons: Vec<DaemonStatus>,
    scheduled: Vec<(Arch, u64)>,
) {
    let mut waiting: BTreeMap<_, _> = scheduled.into_iter().collect();
    // The snapshot already follows upstream daemon order, then architecture.
    let daemons = daemons
        .into_iter()
        .map(
            |DaemonStatus {
                 kind,
                 arch,
                 instances,
                 ..
             }| {
                let (state, start_time, queue) = if let Some(arch) = &arch {
                    waiting.entry(arch.clone()).or_default();
                    let leader = instances
                        .iter()
                        .filter_map(|instance| Some((instance, instance.scheduler.as_ref()?)))
                        .max_by_key(|(_, stats)| stats.epoch);
                    if let Some((leader, stats)) = leader {
                        status.blocked.push(WorkerJobCount {
                            arch: arch.clone(),
                            jobs: stats.notready,
                        });
                        status.build_averages.push(WorkerBuildAverage {
                            arch: arch.clone(),
                            value: perl_number(stats.buildavg),
                        });
                        let state = match leader.state {
                            DaemonState::Running => "running",
                            DaemonState::Booting => "booting",
                        };
                        let queue = WorkerQueue {
                            high: Some(stats.high),
                            medium: Some(stats.med),
                            low: Some(stats.low),
                            next: Some(stats.next),
                        };
                        (state, Some(leader.started_at), Some(queue))
                    } else {
                        ("dead", None, None)
                    }
                } else if let Some(start) = instances.iter().map(|hb| hb.started_at).min() {
                    ("running", Some(start), None)
                } else {
                    ("dead", None, None)
                };
                WorkerDaemon {
                    kind: kind.as_str().to_owned(),
                    arch,
                    state: state.to_owned(),
                    start_time,
                    queue,
                }
            },
        )
        .collect();
    status.waiting = waiting
        .into_iter()
        .map(|(arch, jobs)| WorkerJobCount { arch, jobs })
        .collect();
    status.partitions = vec![WorkerPartition {
        name: None,
        daemons,
    }];
}

// Scheduler build averages are finite. Round once to 15 significant digits,
// then place the decimal point using the rounded exponent, as Perl's %g does.
fn perl_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }
    let mut number = format!("{value:.14e}");
    let (mantissa, exponent) = number.split_once('e').expect("scientific notation");
    let exponent: i32 = exponent.parse().expect("decimal exponent");
    let mantissa_len = mantissa.trim_end_matches('0').trim_end_matches('.').len();
    number.truncate(mantissa_len);
    if !(-4..15).contains(&exponent) {
        write!(number, "e{exponent:+03}").expect("writing to a String is infallible");
        return number;
    }

    let first_digit = usize::from(value.is_sign_negative());
    let dot = first_digit + 1;
    if number.len() > dot {
        number.remove(dot);
    }
    if exponent < 0 {
        number.insert_str(first_digit, "0.");
        for _ in exponent + 1..0 {
            number.insert(first_digit + 2, '0');
        }
    } else {
        let dot = dot + exponent.unsigned_abs() as usize;
        if dot < number.len() {
            number.insert(dot, '.');
        } else {
            number.extend(std::iter::repeat_n('0', dot - number.len()));
        }
    }
    number
}

async fn readiness(redis: &Redis, worker_id: &str, generation: Option<i64>) -> Readiness {
    let Some(json) = best_effort(RedisOp::Heartbeat, redis.heartbeat(worker_id).await).flatten()
    else {
        return Readiness::Down;
    };
    let Ok(heartbeat) = serde_json::from_str::<HeartbeatReadiness>(&json) else {
        return Readiness::Down;
    };
    // Neither a cache hit nor a previous registration's heartbeat establishes liveness.
    if heartbeat.generation.is_some() && heartbeat.generation != generation {
        return Readiness::Down;
    }

    let cached = if let Some(generation) = generation {
        best_effort(
            RedisOp::GetCache,
            redis
                .get_cache(
                    "worker-availability",
                    1,
                    &format!("{worker_id}:{generation}"),
                )
                .await,
        )
        .flatten()
        .and_then(|json| serde_json::from_slice::<CachedReadiness>(&json).ok())
    } else {
        None
    };
    let accepting = cached.map_or_else(
        || {
            heartbeat
                .accepting
                .unwrap_or(heartbeat.generation.is_none())
        },
        |cached| {
            // During upgrades an old dispatcher can still write an unversioned
            // heartbeat. Do not let it confirm the new session's positive Ready.
            cached.accepting && heartbeat.generation.is_some()
        },
    );
    if accepting {
        Readiness::Accepting
    } else {
        Readiness::NotAccepting
    }
}

#[cfg(test)]
mod tests {
    use super::perl_number;

    #[test]
    fn perl_number_rounds_to_fifteen_significant_digits() {
        for (value, expected) in [
            (1200.0, "1200"),
            (1140.0, "1140"),
            (1_140.000_000_000_000_2, "1140"),
            (0.0, "0"),
            (-0.0, "0"),
            (2.5125, "2.5125"),
            (-1.234_567_890_123_456, "-1.23456789012346"),
        ] {
            assert_eq!(perl_number(value), expected, "value {value:?}");
        }
    }

    #[test]
    fn perl_number_selects_notation_from_the_rounded_exponent() {
        for (value, expected) in [
            (1.2e-4, "0.00012"),
            (1.2e-5, "1.2e-05"),
            (9.999_999_999_999_996e-5, "0.0001"),
            (1.2e14, "120000000000000"),
            (1.2e15, "1.2e+15"),
            (999_999_999_999_999.6, "1e+15"),
            (1e100, "1e+100"),
        ] {
            assert_eq!(perl_number(value), expected, "value {value:?}");
        }
    }
}
