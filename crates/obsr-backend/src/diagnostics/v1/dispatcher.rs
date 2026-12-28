use std::collections::HashMap;

use obsr_db::build::diagnostic_queue::{MAX_QUEUE_PAGE, QueueCursor, QueueFilter, QueueJob};
use obsr_db::build::jobs::{BuildJobState, PgBuildJobQueue, PgBuildJobs};
use obsr_db::build::workers::{PgWorkers, Worker, WorkerRepository, component_registrations};
use obsr_db::redis::{RedisOp, WorkerBuildSnapshot, best_effort};
use obsr_model::types::{
    Arch, JobId, MultibuildName, ProjectName, RepoName, ResourceVector, WaitReason,
};
use serde::Serialize;
use time::OffsetDateTime;

use super::{DiagnosticError, Diagnostics, JobReference, Snapshot, Source, SourceState};

/// Common filters for dispatcher queue and worker diagnostics.
#[derive(Debug, Default, Clone, Copy)]
pub struct DispatcherFilter<'a> {
    /// Build architecture, not the worker's native host architecture.
    pub arch: Option<&'a Arch>,
    /// The required pool for waiting jobs or the assigned worker's registered pool.
    pub pool: Option<&'a str>,
    /// Exact job ID. The workers view shows only the worker assigned to this job.
    pub job_id: Option<JobId>,
}

impl<'a> DispatcherFilter<'a> {
    fn validate(self, limit: u32) -> Result<(), DiagnosticError> {
        if !(1..=MAX_QUEUE_PAGE).contains(&limit)
            || self.job_id.is_some_and(|id| id.get() <= 0)
            || self.pool.is_some_and(|pool| pool.contains('\0'))
        {
            return Err(DiagnosticError::InvalidInput);
        }
        Ok(())
    }

    fn queue_filter(self) -> QueueFilter<'a> {
        QueueFilter {
            arch: self.arch,
            pool: self.pool,
            job_id: self.job_id,
        }
    }
}

/// Dispatcher-visible jobs plus a waiting summary independent of the page boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DispatcherQueue {
    /// Scheduled jobs eligible for dispatcher consideration.
    pub waiting: u64,
    /// Whole seconds since the oldest eligible job became ready; absent for an empty queue.
    pub oldest_wait_seconds: Option<i64>,
    /// Eligible scheduled jobs and active assignments in ascending job ID order.
    pub jobs: Vec<DispatcherJob>,
}

/// A job observed by the dispatcher queue, without its assignment token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DispatcherJob {
    /// Durable job and attempt; attempt zero means no assignment was issued.
    pub job: JobReference,
    /// Target project.
    pub project: ProjectName,
    /// Target repository.
    pub repository: RepoName,
    /// Build architecture.
    pub arch: Arch,
    /// Target package, including its multibuild flavor.
    pub package: MultibuildName,
    /// State in the PostgreSQL snapshot.
    pub state: DispatcherJobState,
    /// Required pool when waiting, or the assigned worker's registered pool.
    pub pool: Option<String>,
    /// Time the job became ready.
    #[serde(with = "time::serde::rfc3339")]
    pub ready_at: OffsetDateTime,
    /// Last persisted wait classification, not a live eligibility check or a match counter.
    pub last_wait_reason: Option<WaitReason>,
    /// Assigned worker, if any.
    pub worker_id: Option<String>,
    /// PostgreSQL lease deadline, which can have passed and is not evidence of worker liveness.
    #[serde(with = "time::serde::rfc3339::option")]
    pub lease_expires_at: Option<OffsetDateTime>,
}

/// The subset of job states covered by the dispatcher queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatcherJobState {
    /// Waiting for a worker.
    Scheduled,
    /// Assigned, but the worker has not yet reported a start.
    Dispatched,
    /// The worker reported the start.
    Building,
}

impl TryFrom<QueueJob> for DispatcherJob {
    type Error = DiagnosticError;

    fn try_from(row: QueueJob) -> Result<Self, Self::Error> {
        let state = match row.state {
            BuildJobState::Scheduled => DispatcherJobState::Scheduled,
            BuildJobState::Dispatched => DispatcherJobState::Dispatched,
            BuildJobState::Building => DispatcherJobState::Building,
            _ => return Err(DiagnosticError::Unavailable),
        };
        let (project, repository, arch) = row.prpa.into_parts();
        Ok(Self {
            job: JobReference::from(row.job),
            project,
            repository,
            arch,
            package: row.package_name,
            state,
            pool: row.pool,
            ready_at: row.ready_at,
            last_wait_reason: row.wait_reason,
            worker_id: row.worker_id,
            lease_expires_at: row.lease.map(|lease| lease.expires_at),
        })
    }
}

/// Worker registration, generation-fenced heartbeat and active capacity evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DispatcherWorker {
    /// Durable worker identity.
    pub worker_id: String,
    /// Registered pool.
    pub pool: String,
    /// Native architecture.
    pub host_arch: Arch,
    /// Architectures the worker advertises for builds.
    pub build_arches: Vec<Arch>,
    /// Time of administrative disable, independently of reachability.
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_at: Option<OffsetDateTime>,
    /// Whether the current registration has a live heartbeat.
    pub reachability: WorkerReachability,
    /// Last heartbeat for the current registration, even if it has since expired.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    /// Advertised slot count.
    pub slots: u32,
    /// Total capacity, when the worker reported all dimensions.
    pub total_capacity: Option<ResourceVector>,
    /// Capacity charged by active attempts with a current grant. Absent if none is priced.
    pub charged_capacity: Option<ResourceVector>,
    /// Estimated headroom for an online, enabled worker with complete capacity accounting.
    /// This is not a promise that the dispatcher can assign a particular job.
    pub available_capacity: Option<ResourceVector>,
    /// Number of active attempts with a current grant for this worker.
    pub priced_jobs: u64,
    /// Number of active attempts with missing or stale grants for this worker.
    pub unpriced_jobs: u64,
}

/// Reachability from the current worker registration's heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerReachability {
    /// Valkey observed a live heartbeat for this generation.
    Online,
    /// Valkey was readable but had no live heartbeat for this generation.
    Offline,
    /// Valkey was unavailable or the registration has no heartbeat generation.
    Unknown,
}

impl Diagnostics<'_> {
    /// Reads a bounded PostgreSQL queue page without claiming, reclassifying or replaying jobs.
    ///
    /// Match skip counters are process-wide metrics, not evidence about any row in this view.
    ///
    /// # Errors
    ///
    /// Returns invalid input for an invalid filter, cursor or limit, and unavailable for
    /// a PostgreSQL read failure.
    pub async fn dispatcher_queue(
        &self,
        filter: DispatcherFilter<'_>,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Snapshot<DispatcherQueue, JobId>, DiagnosticError> {
        filter.validate(limit)?;
        if after.is_some_and(|id| id.get() <= 0) {
            return Err(DiagnosticError::InvalidInput);
        }
        let page = PgBuildJobQueue::new(&self.backend.db)
            .diagnostic_queue(
                filter.queue_filter(),
                after.map(|after| QueueCursor { after }),
                limit,
            )
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        let data = DispatcherQueue {
            waiting: page.waiting,
            oldest_wait_seconds: page.oldest_wait.map(time::Duration::whole_seconds),
            jobs: page
                .jobs
                .into_iter()
                .map(DispatcherJob::try_from)
                .collect::<Result<_, _>>()?,
        };
        Ok(self.snapshot(
            data,
            vec![Source::new(
                "dispatcher_queue",
                Some(page.observed_at),
                SourceState::Fresh,
            )],
            page.next_cursor.map(|cursor| cursor.after),
        ))
    }

    /// Reads a worker ID-ordered page and at most one page of Valkey heartbeat evidence.
    ///
    /// An architecture filter matches any advertised build architecture. With a job filter,
    /// only a current assignment contributes a worker; the worker's capacity is still based
    /// on all its active jobs.
    ///
    /// # Errors
    ///
    /// Returns invalid input for an invalid filter, cursor or limit, and unavailable for
    /// a PostgreSQL read failure. Unavailable Valkey evidence leaves reachability unknown.
    pub async fn workers(
        &self,
        filter: DispatcherFilter<'_>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Snapshot<Vec<DispatcherWorker>, String>, DiagnosticError> {
        filter.validate(limit)?;
        if after.is_some_and(|id| id.is_empty() || id.len() > 128 || id.contains('\0')) {
            return Err(DiagnosticError::InvalidInput);
        }
        let mut sources = Vec::new();
        let assigned = if filter.job_id.is_some() {
            let page = PgBuildJobQueue::new(&self.backend.db)
                .diagnostic_queue(filter.queue_filter(), None, 1)
                .await
                .map_err(|_| DiagnosticError::Unavailable)?;
            sources.push(Source::new(
                "dispatcher_queue",
                Some(page.observed_at),
                SourceState::Fresh,
            ));
            let Some(worker_id) = page.jobs.into_iter().next().and_then(|job| job.worker_id) else {
                return Ok(self.snapshot(Vec::new(), sources, None));
            };
            Some(worker_id)
        } else {
            None
        };

        let unavailable = |_| DiagnosticError::Unavailable;
        let mut tx = self.backend.db.pool().begin().await.map_err(unavailable)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        let observed_at: OffsetDateTime = sqlx::query_scalar("SELECT statement_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(unavailable)?;
        sources.push(Source::new(
            "worker_registry",
            Some(observed_at),
            SourceState::Fresh,
        ));
        let mut workers = if let Some(id) = assigned {
            PgWorkers
                .get(&mut tx, &id)
                .await
                .map_err(|_| DiagnosticError::Unavailable)?
                .into_iter()
                .collect()
        } else {
            PgWorkers
                .list(&mut tx)
                .await
                .map_err(|_| DiagnosticError::Unavailable)?
        };
        workers.retain(|worker| matches_worker(worker, filter, after));
        // The registry orders worker IDs using PostgreSQL's "C" collation, the
        // same byte order as the exclusive cursor.
        let has_more = workers.len() > limit as usize;
        workers.truncate(limit as usize);
        if workers.is_empty() {
            tx.commit().await.map_err(unavailable)?;
            return Ok(self.snapshot(Vec::new(), sources, None));
        }
        let next_cursor = workers
            .last()
            .filter(|_| has_more)
            .map(|worker| worker.hello.worker_id.clone());

        let mut grants: HashMap<_, _> = PgBuildJobs
            .active_grants(&mut tx)
            .await
            .map_err(|_| DiagnosticError::Unavailable)?
            .into_iter()
            .filter(|row| on_page(&workers, &row.worker_id))
            .map(|row| {
                (
                    row.worker_id,
                    ActiveCapacity {
                        charged: row.charged,
                        priced_jobs: row.priced_jobs,
                        unpriced_jobs: row.unpriced_jobs,
                    },
                )
            })
            .collect();
        sources.push(Source::new(
            "worker_grants",
            Some(observed_at),
            SourceState::Fresh,
        ));
        let generations: HashMap<_, _> = if self.backend.redis.is_some() {
            component_registrations(&mut tx)
                .await
                .map_err(|_| DiagnosticError::Unavailable)?
                .into_iter()
                .filter(|row| on_page(&workers, &row.worker_id))
                .filter_map(|row| Some((row.worker_id, row.generation?)))
                .collect()
        } else {
            HashMap::new()
        };
        tx.commit().await.map_err(unavailable)?;

        let snapshots = if let Some(redis) = &self.backend.redis {
            let ids: Vec<_> = workers
                .iter()
                .map(|row| row.hello.worker_id.as_str())
                .collect();
            best_effort(
                RedisOp::WorkerBuildSnapshots,
                redis.worker_build_snapshots(&ids).await,
            )
        } else {
            None
        };
        let heartbeat_observed_at = snapshots.as_ref().map(|_| OffsetDateTime::now_utc());
        let mut snapshots = snapshots.unwrap_or_default().into_iter();
        let data: Vec<_> = workers
            .into_iter()
            .map(|row| {
                let id = &row.hello.worker_id;
                let generation = generations.get(id).copied();
                let heartbeat = snapshots.next().map(|value| value.map(Heartbeat::from));
                let (reachability, last_seen_at) = reachability(generation, heartbeat);
                let grants = grants.remove(id).unwrap_or_default();
                worker_evidence(row, grants, reachability, last_seen_at)
            })
            .collect();
        let state = if data
            .iter()
            .any(|row| row.reachability == WorkerReachability::Unknown)
        {
            SourceState::Unavailable
        } else {
            SourceState::Fresh
        };
        sources.push(Source::new(
            "worker_heartbeats",
            heartbeat_observed_at,
            state,
        ));
        Ok(self.snapshot(data, sources, next_cursor))
    }
}

fn matches_worker(worker: &Worker, filter: DispatcherFilter<'_>, after: Option<&str>) -> bool {
    let hello = &worker.hello;
    after.is_none_or(|id| hello.worker_id.as_str() > id)
        && filter
            .arch
            .is_none_or(|arch| hello.build_arches.contains(arch))
        && filter.pool.is_none_or(|pool| hello.pool == pool)
}

fn on_page(workers: &[Worker], id: &str) -> bool {
    workers
        .binary_search_by(|worker| worker.hello.worker_id.as_str().cmp(id))
        .is_ok()
}

struct Heartbeat {
    generation: i64,
    online: bool,
    last_seen_at: Option<OffsetDateTime>,
}

impl From<WorkerBuildSnapshot> for Heartbeat {
    fn from(snapshot: WorkerBuildSnapshot) -> Self {
        Self {
            generation: snapshot.generation,
            online: snapshot.online,
            last_seen_at: snapshot.last_seen_at,
        }
    }
}

fn reachability(
    generation: Option<i64>,
    heartbeat: Option<Option<Heartbeat>>,
) -> (WorkerReachability, Option<OffsetDateTime>) {
    let (Some(generation), Some(heartbeat)) = (generation, heartbeat) else {
        return (WorkerReachability::Unknown, None);
    };
    match heartbeat.filter(|heartbeat| heartbeat.generation == generation) {
        Some(heartbeat) if heartbeat.online => (WorkerReachability::Online, heartbeat.last_seen_at),
        Some(heartbeat) => (WorkerReachability::Offline, heartbeat.last_seen_at),
        None => (WorkerReachability::Offline, None),
    }
}

#[derive(Default)]
struct ActiveCapacity {
    charged: Option<ResourceVector>,
    priced_jobs: u64,
    unpriced_jobs: u64,
}

fn worker_evidence(
    worker: Worker,
    grants: ActiveCapacity,
    reachability: WorkerReachability,
    last_seen_at: Option<OffsetDateTime>,
) -> DispatcherWorker {
    let hello = worker.hello;
    let total_capacity = hello.effective_capacity();
    let available_capacity = capacity_headroom(
        total_capacity,
        grants.charged.unwrap_or_default(),
        grants.unpriced_jobs,
        reachability,
        worker.disabled_at,
    );
    DispatcherWorker {
        worker_id: hello.worker_id,
        pool: hello.pool,
        host_arch: hello.host_arch,
        build_arches: hello.build_arches,
        disabled_at: worker.disabled_at,
        reachability,
        last_seen_at,
        slots: hello.slots,
        total_capacity,
        charged_capacity: grants.charged,
        available_capacity,
        priced_jobs: grants.priced_jobs,
        unpriced_jobs: grants.unpriced_jobs,
    }
}

fn capacity_headroom(
    total: Option<ResourceVector>,
    charged: ResourceVector,
    unpriced_jobs: u64,
    reachability: WorkerReachability,
    disabled_at: Option<OffsetDateTime>,
) -> Option<ResourceVector> {
    if unpriced_jobs > 0 || reachability != WorkerReachability::Online || disabled_at.is_some() {
        return None;
    }
    total.map(|total| ResourceVector {
        cpu_millis: total.cpu_millis.saturating_sub(charged.cpu_millis),
        memory_bytes: total.memory_bytes.saturating_sub(charged.memory_bytes),
        disk_bytes: total.disk_bytes.saturating_sub(charged.disk_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::{Heartbeat, WorkerReachability, capacity_headroom, reachability};
    use obsr_model::types::ResourceVector;
    use time::OffsetDateTime;

    #[test]
    fn dispatcher_diagnostics_fence_even_live_old_heartbeats() {
        let seen_at = OffsetDateTime::UNIX_EPOCH;
        let heartbeat = |generation, online| {
            Some(Some(Heartbeat {
                generation,
                online,
                last_seen_at: Some(seen_at),
            }))
        };
        assert_eq!(
            reachability(Some(3), heartbeat(2, true)),
            (WorkerReachability::Offline, None)
        );
        assert_eq!(
            reachability(Some(3), heartbeat(3, false)),
            (WorkerReachability::Offline, Some(seen_at)),
        );
        assert_eq!(
            reachability(Some(3), heartbeat(3, true)),
            (WorkerReachability::Online, Some(seen_at)),
        );
        assert_eq!(
            reachability(Some(3), None),
            (WorkerReachability::Unknown, None)
        );
        assert_eq!(
            reachability(None, heartbeat(3, true)),
            (WorkerReachability::Unknown, None)
        );
    }

    #[test]
    fn dispatcher_diagnostics_do_not_hide_missing_grants_or_report_negative_capacity() {
        let total = ResourceVector {
            cpu_millis: 2_000,
            memory_bytes: 128,
            disk_bytes: 256,
        };
        let charged = ResourceVector {
            cpu_millis: 3_000,
            memory_bytes: 64,
            disk_bytes: 256,
        };
        assert_eq!(
            capacity_headroom(Some(total), charged, 0, WorkerReachability::Online, None),
            Some(ResourceVector {
                cpu_millis: 0,
                memory_bytes: 64,
                disk_bytes: 0
            }),
        );
        assert_eq!(
            capacity_headroom(Some(total), charged, 1, WorkerReachability::Online, None),
            None,
        );
        assert_eq!(
            capacity_headroom(Some(total), charged, 0, WorkerReachability::Unknown, None),
            None,
        );
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn dispatcher_diagnostics_filter_and_page_durable_workers_and_jobs() -> anyhow::Result<()>
    {
        use std::net::TcpListener;
        use std::time::Duration;

        use obsr_db::build::jobs::{BuildJobSelector, PgBuildJobQueue};
        use obsr_db::build::workers::{
            PgWorkers, WorkerHello, WorkerRepository, next_component_registration,
        };
        use obsr_db::dispatch::DispatchQueue;
        use obsr_db::redis::{Redis, RedisOptions};
        use obsr_db::testing::{TestDb, TestRedis};
        use obsr_model::types::{Arch, JobId, WaitReason};

        use super::{DispatcherFilter, DispatcherJobState};
        use crate::{Backend, diagnostics::v1::Diagnostics};

        let (db, valkey) = tokio::join!(TestDb::start(), TestRedis::start());
        let redis = valkey.redis();
        let arch: Arch = "x86_64".parse()?;
        let host: Arch = "aarch64".parse()?;
        let pool = db.db().pool();
        let backend = Backend::connect(db.db().clone(), "unused-diagnostics-token")?;
        let online_backend = backend.clone().with_redis(redis.clone());
        let mut hello = WorkerHello {
            worker_id: "a-second-page".into(),
            pool: "build".into(),
            host_arch: host.clone(),
            build_arches: vec![arch.clone()],
            hardware: None,
            sandbox: "podman".into(),
            host_labels: Vec::new(),
            linux: None,
            worker_version: "2.0.0".into(),
            protocol_revision: 2,
            slots: 1,
            capacity: Some(ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 128,
                disk_bytes: 256,
            }),
            execution_class: None,
            capabilities: Default::default(),
        };
        let mut tx = pool.begin().await?;
        PgWorkers
            .register(&mut tx, &hello, "private-subject")
            .await?;
        next_component_registration(&mut tx, &hello.worker_id).await?;
        hello.worker_id = "Z-first-page".into();
        PgWorkers
            .register(&mut tx, &hello, "private-subject")
            .await?;
        let generation = next_component_registration(&mut tx, &hello.worker_id).await?;
        hello.worker_id = "0-other-pool".into();
        hello.pool = "other".into();
        PgWorkers
            .register(&mut tx, &hello, "private-subject")
            .await?;
        hello.worker_id = "1-other-arch".into();
        hello.pool = "build".into();
        hello.build_arches = vec![host.clone()];
        PgWorkers
            .register(&mut tx, &hello, "private-subject")
            .await?;
        tx.commit().await?;
        assert!(
            redis
                .register_worker_build("Z-first-page", generation, "private-session", None)
                .await?
        );
        assert!(
            redis
                .refresh_worker_build("Z-first-page", "private-session")
                .await?
        );

        let job_id = JobId::new(
            sqlx::query_scalar(
                "WITH shards AS (
                INSERT INTO storage_shards (kind, name, internal_url, external_url)
                VALUES ('src', 'diagnostics', 'http://src.test', 'https://src.test'),
                       ('repo', 'diagnostics', 'http://repo.test', 'https://repo.test')
                RETURNING id, kind
            ), project AS (
                INSERT INTO projects (name, src_shard_id, repo_shard_id)
                SELECT 'Test', src.id, repo.id FROM shards src, shards repo
                WHERE src.kind = 'src' AND repo.kind = 'repo'
                RETURNING id, repo_shard_id
            ), repo AS (
                INSERT INTO repositories (project_id, name)
                SELECT id, 'standard' FROM project RETURNING id
            )
            INSERT INTO build_jobs (
                repository_id, repo_shard_id, arch, package_name, job_name,
                srcmd5, versrel, bcnt, buildinfo, epoch
            )
            SELECT repo.id, project.repo_shard_id, 'x86_64', 'pkg', 'pkg',
                'd41d8cd98f00b204e9800998ecf8427e', '1-1', 1, '<buildinfo/>', 1
            FROM repo, project RETURNING id",
            )
            .fetch_one(pool)
            .await?,
        );
        let claims = PgBuildJobQueue::new(db.db())
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: arch.clone(),
                    host_arch: host,
                    session_id: "private-session".into(),
                },
                1,
                Duration::from_secs(600),
                "Z-first-page",
            )
            .await?;
        assert_eq!(claims[0].item.lease.job.id, job_id);
        sqlx::query(
            "INSERT INTO build_jobs (
                repository_id, repo_shard_id, arch, package_name, job_name, srcmd5,
                versrel, bcnt, buildinfo, epoch, ready_at, wait_reason
            )
            SELECT j.repository_id, j.repo_shard_id, j.arch, v.name, v.name, j.srcmd5,
                j.versrel, j.bcnt, j.buildinfo, j.epoch, statement_timestamp() - interval '4 minutes',
                v.reason
            FROM build_jobs j
            CROSS JOIN (VALUES ('worker-missing', 'no_worker'), ('insufficient', 'capacity'))
                v(name, reason)
            WHERE j.id = $1 ORDER BY v.name DESC",
        ).bind(job_id.get()).execute(pool).await?;
        let durable_jobs = "SELECT jsonb_agg(to_jsonb(j) ORDER BY id) FROM build_jobs j";
        let before: serde_json::Value = sqlx::query_scalar(durable_jobs).fetch_one(pool).await?;

        let filter = DispatcherFilter {
            arch: Some(&arch),
            pool: Some("build"),
            job_id: None,
        };
        let diagnostics = Diagnostics::new(&online_backend, None, "trace");
        let first = diagnostics.workers(filter, None, 1).await?;
        let [worker] = first.data.as_slice() else {
            panic!("expected the first worker page");
        };
        assert_eq!(worker.worker_id, "Z-first-page");
        assert_eq!(worker.reachability, WorkerReachability::Online);
        assert!(worker.last_seen_at.is_some());
        assert_eq!(worker.unpriced_jobs, 1);
        assert_eq!(worker.charged_capacity, None);
        assert_eq!(worker.available_capacity, None);
        assert!(!first.partial);
        let next = diagnostics
            .workers(filter, first.next_cursor.as_deref(), 1)
            .await?;
        let [worker] = next.data.as_slice() else {
            panic!("expected the second worker page");
        };
        assert_eq!(worker.worker_id, "a-second-page");
        assert_eq!(worker.reachability, WorkerReachability::Offline);
        assert_eq!(worker.last_seen_at, None);
        assert_eq!(next.next_cursor, None);

        let job = DispatcherFilter {
            job_id: Some(job_id),
            ..filter
        };
        let unreachable = TcpListener::bind(("127.0.0.1", 0))?;
        let failing_backend = backend.with_redis(Redis::new(
            format!("redis://{}/", unreachable.local_addr()?),
            RedisOptions {
                command_timeout: Duration::from_millis(30),
                ..RedisOptions::default()
            },
        )?);
        let unknown_view = Diagnostics::new(&failing_backend, None, "trace")
            .workers(job, None, 100)
            .await?;
        let [worker] = unknown_view.data.as_slice() else {
            panic!("expected only the assigned worker");
        };
        assert_eq!(worker.worker_id, "Z-first-page");
        assert_eq!(worker.reachability, WorkerReachability::Unknown);
        assert!(unknown_view.partial);
        let queued = diagnostics.dispatcher_queue(job, None, 100).await?;
        assert_eq!(queued.data.waiting, 0);
        let [row] = queued.data.jobs.as_slice() else {
            panic!("expected only the requested job");
        };
        assert_eq!(row.state, DispatcherJobState::Dispatched);
        assert_eq!(row.job.attempt.get(), 1);
        assert!(row.lease_expires_at.is_some());
        let queue_filter = DispatcherFilter {
            arch: Some(&arch),
            ..DispatcherFilter::default()
        };
        let first_jobs = diagnostics.dispatcher_queue(queue_filter, None, 1).await?;
        assert_eq!(first_jobs.data.jobs[0].job.id, job_id);
        assert_eq!(first_jobs.data.waiting, 2);
        assert!(
            first_jobs
                .data
                .oldest_wait_seconds
                .is_some_and(|age| age >= 240)
        );
        let waiting = diagnostics
            .dispatcher_queue(queue_filter, first_jobs.next_cursor, 2)
            .await?;
        assert_eq!(waiting.data.waiting, 2);
        assert_eq!(waiting.next_cursor, None);
        let [missing, constrained] = waiting.data.jobs.as_slice() else {
            panic!("expected both classified waiting jobs");
        };
        assert_eq!(missing.last_wait_reason, Some(WaitReason::NoWorker));
        assert_eq!(constrained.last_wait_reason, Some(WaitReason::Capacity));
        assert_eq!(constrained.job.attempt.get(), 0);
        let after: serde_json::Value = sqlx::query_scalar(durable_jobs).fetch_one(pool).await?;
        assert!(
            after == before,
            "diagnostic reads changed job or lease state"
        );
        let wire = serde_json::to_string(&(first, queued))?;
        for private in [
            "private-subject",
            "private-session",
            "lease_id",
            "https://",
            "http://",
        ] {
            assert!(!wire.contains(private), "diagnostics exposed {private}");
        }
        Ok(())
    }
}
