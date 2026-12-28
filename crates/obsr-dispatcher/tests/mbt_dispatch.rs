use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobSelector, BuildJobState, CancelMode, FailureStage,
    JobAttempt, JobLease, PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::workers::{PgWorkers, WorkerAvailability, WorkerRepository};
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, sizing_pools, telemetry};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::lease::Claim;
use obsr_db::sign::{PgSignTaskQueue, SignOutcome, SignTask};
use obsr_db::testing::{
    TestDb, TestRedis, expire_build_job_badhost, expire_build_job_lease,
    terminate_advisory_lock_holder,
};
use obsr_db::transitions::StateMachine;
use obsr_dispatcher::liveness::{Heartbeat, Liveness, Readiness};
use obsr_dispatcher::testing::{self, FakeWorker, FaultLiveness, JobFixture, Loopback};
use obsr_dispatcher::{Clock, Gateway, ManualClock, reaper};
use obsr_model::types::{FailureClass, JobId};
use obsr_proto::worker::v1;
use obsr_proto::worker::v1::session_request::Message as ToGateway;
use obsr_proto::worker::v1::session_response::Message as ToWorker;
use quint_connect::runner::{self, RunConfig};
use quint_connect::{Config, Driver, State, Step, switch};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const WORKERS: [&str; 2] = ["mbt-1", "mbt-2"];
const JOBS: std::ops::RangeInclusive<usize> = 1..=2;
const PACKAGE: &str = "dispatch-mbt";
const POOL: &str = "dispatch-mbt";
const RESOURCE_PROTOCOL: u32 = 2;
// At most five accepted attempts for each of the two revisions of PACKAGE.
const ATTEMPT_HISTORY: u32 = 10;
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_secs(30 * 60);
const TICK: Duration = Duration::from_secs(2);
const LEASE_TICKS: u8 = 2;
const BADHOST_TICKS: u8 = 2;

#[test]
fn dispatch_traces() -> Result<()> {
    let seed = std::env::var("QUINT_SEED").unwrap_or_else(|_| "0x4f425352".into());
    let max_samples = std::env::var("OBSR_MBT_TRACES")
        .unwrap_or_else(|_| "50".into())
        .parse::<usize>()
        .context("invalid OBSR_MBT_TRACES")?;
    ensure!(max_samples > 0, "OBSR_MBT_TRACES must be positive");
    eprintln!("QUINT_SEED={seed} OBSR_MBT_TRACES={max_samples}");
    replay("dispatch_mbt", "replayInit", max_samples, 64, seed)
}

#[test]
fn dispatch_regressions() -> Result<()> {
    for (init, steps) in [
        ("staleFinishInit", 8),
        ("supersedeInit", 7),
        ("reapCancelledInit", 8),
        ("resourceRetryInit", 13),
        ("badhostClearInit", 15),
        ("badhostRestartInit", 12),
        ("badhostLateInit", 7),
    ] {
        replay("dispatch_mbt_regress", init, 1, steps, "0x1".into())?;
    }
    Ok(())
}

fn replay(spec: &str, init: &str, max_samples: usize, steps: usize, seed: String) -> Result<()> {
    let mut replayed = 0;
    let mut history = Vec::new();
    runner::run_test(
        Replay {
            runtime: Builder::new_current_thread().enable_all().build()?,
            trace: None,
            replayed: &mut replayed,
            history: &mut history,
        },
        runner::Config {
            test_name: format!("dispatch MBT ({init})"),
            gen_config: RunConfig {
                spec: format!(
                    "{}/../../spec/dispatch/{spec}.qnt",
                    env!("CARGO_MANIFEST_DIR")
                ),
                main: Some("dispatch_mbt".into()),
                init: Some(init.into()),
                step: Some("replayStep".into()),
                max_samples: Some(max_samples),
                max_steps: Some(steps),
                seed,
            },
        },
    )
    .map_err(|error| {
        let context = format!("{init}, trace {replayed}:\n{}", history.join("\n"));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/mbt");
        if let Err(io) = std::fs::create_dir_all(&dir).and_then(|()| {
            std::fs::write(
                dir.join("dispatch-failure.txt"),
                format!("{context}\n{error:#}\n"),
            )
        }) {
            eprintln!("could not save dispatch failure: {io}");
        }
        error.context(context)
    })?;
    ensure!(
        replayed == max_samples,
        "expected {max_samples} traces, replayed {replayed}"
    );
    if spec == "dispatch_mbt_regress" {
        ensure!(history.len() == steps + 1, "incomplete {init}: {history:?}");
    }
    Ok(())
}

struct Replay<'run> {
    runtime: Runtime,
    trace: Option<Trace>,
    replayed: &'run mut usize,
    history: &'run mut Vec<String>,
}

impl Drop for Replay<'_> {
    fn drop(&mut self) {
        if let Some(trace) = self.trace.take() {
            self.runtime.block_on(trace.close());
        }
    }
}

impl Driver for Replay<'_> {
    type State = Projection;

    fn config() -> Config {
        Config {
            state: &["dispatch_mbt::dispatch::state"],
            ..Config::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result<()> {
        let init = matches!(
            step.action_taken.as_str(),
            "replayInit"
                | "init"
                | "staleFinishInit"
                | "supersedeInit"
                | "reapCancelledInit"
                | "resourceRetryInit"
                | "badhostClearInit"
                | "badhostRestartInit"
                | "badhostLateInit"
        );
        if init {
            self.history.clear();
            *self.replayed += 1;
        }
        self.history.push(step.to_string());
        if init {
            if let Some(trace) = self.trace.take() {
                self.runtime.block_on(trace.close());
            }
            self.trace = Some(self.runtime.block_on(Trace::new())?);
            return Ok(());
        }
        let trace = self.trace.as_mut().context("trace did not initialize")?;
        self.runtime
            .block_on(async { timeout(STEP_TIMEOUT, trace.step(step)).await })
            .with_context(|| format!("timed out during {}", step.action_taken))?
            .with_context(|| format!("replaying {}", step.action_taken))
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Projection {
    jobs: BTreeMap<usize, JobView>,
    sequence: usize,
    epoch: i64,
    redis: bool,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct JobView {
    row: Durable,
    accepted: bool,
    informed: String,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "ModelRow")]
struct Durable {
    status: String,
    attempt: u32,
    last_lease: usize,
    expired: bool,
    worker: usize,
    cancel: String,
    committed: bool,
    resource_retries: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelRow {
    status: String,
    attempt: u32,
    last_lease: usize,
    lease_ticks: u8,
    worker: usize,
    cancel: String,
    committed: String,
    resource_retries: u32,
}

impl From<ModelRow> for Durable {
    fn from(row: ModelRow) -> Self {
        let active = matches!(row.status.as_str(), "dispatched" | "building");
        Self {
            status: row.status,
            attempt: row.attempt,
            last_lease: row.last_lease,
            expired: active && row.lease_ticks == 0,
            worker: if active { row.worker } else { 0 },
            cancel: row.cancel,
            committed: !row.committed.is_empty(),
            resource_retries: row.resource_retries,
        }
    }
}

impl State<Replay<'_>> for Projection {
    fn from_driver(driver: &Replay<'_>) -> Result<Self> {
        let trace = driver.trace.as_ref().context("trace did not initialize")?;
        driver.runtime.block_on(trace.project())
    }
}

// Lease and heartbeat clocks are separate in production. Tick backdates PG
// leases exactly at the model boundary. A scoped offset makes one heartbeat
// due for renewal or an administrative recheck without waiting on real time.
struct ReplayClock {
    time: ManualClock,
    offset: AtomicI64,
}

impl ReplayClock {
    fn shift(&self, offset: i64) -> ClockShift<'_> {
        self.offset.store(offset, Ordering::Relaxed);
        ClockShift(&self.offset)
    }
}

impl Clock for ReplayClock {
    fn now(&self) -> OffsetDateTime {
        self.time.now() + time::Duration::seconds(self.offset.load(Ordering::Relaxed))
    }
}

struct ClockShift<'clock>(&'clock AtomicI64);

impl Drop for ClockShift<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

struct RecordingLiveness {
    store: FaultLiveness,
    barrier_only: AtomicBool,
    generation: AtomicU64,
    recorded: Notify,
}

#[tonic::async_trait]
impl Liveness for RecordingLiveness {
    async fn record(
        &self,
        worker: &str,
        readiness: Readiness<'_>,
        assignments: &[(JobLease, i64)],
    ) {
        if !self.barrier_only.load(Ordering::Relaxed) {
            self.store.record(worker, readiness, assignments).await;
        }
        self.generation.fetch_add(1, Ordering::Release);
        self.recorded.notify_one();
    }

    async fn heartbeat(&self, worker: &str) -> Heartbeat {
        self.store.heartbeat(worker).await
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize)]
struct Token {
    attempt: u32,
    lease: usize,
    worker: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum MessageKind {
    Assign,
    Cancel,
    Renew,
    Commit,
    Finish,
}

#[derive(Debug, Eq, Hash, PartialEq, Deserialize)]
struct Message {
    kind: MessageKind,
    token: Token,
    payload: String,
}

#[derive(Clone, Copy)]
enum Delivery {
    Take,
    Keep,
    ResourceRetry { keep: bool },
}

#[derive(Clone, Copy)]
struct Commit {
    outcome: v1::JobOutcome,
    oom: bool,
}

struct Assignment {
    lease: JobLease,
    capability: String,
    deadline: u64,
    last_renew_at: i64,
    token: Token,
    stream: Option<u64>,
}

#[derive(Default)]
struct Worker {
    route: usize,
    generation: u64,
    incarnation: u64,
    advertised_incarnation: Option<String>,
    session_id: String,
    connection: Option<FakeWorker>,
}

#[derive(Default)]
struct Job {
    id: Option<JobId>,
    last_lease: usize,
    lease_ticks: u8,
    badhosts: [u8; WORKERS.len()],
    pending: HashSet<Message>,
    accepted: bool,
    informed: Option<CancelMode>,
}

impl Job {
    fn retire(&mut self) {
        self.lease_ticks = 0;
        self.clear_worker();
    }

    fn clear_worker(&mut self) {
        self.accepted = false;
        self.informed = None;
    }
}

struct Replica {
    gateway: Gateway,
    server: Loopback,
}

struct Trace {
    workers: [Worker; WORKERS.len()],
    jobs: BTreeMap<usize, Job>,
    replicas: [Replica; 2],
    assignments: Vec<Assignment>,
    commits: HashMap<usize, Commit>,
    signing: HashMap<JobId, Claim<SignTask>>,
    clock: Arc<ReplayClock>,
    live: Arc<RecordingLiveness>,
    fixture: JobFixture,
    scheduler: Option<Leadership>,
    leader: Leadership,
    prior_epoch: Option<i64>,
    pg: TestDb,
    redis: TestRedis,
}

impl Trace {
    async fn new() -> Result<Self> {
        let (pg, redis) = tokio::join!(TestDb::start(), TestRedis::start());
        let clock = Arc::new(ReplayClock {
            time: ManualClock::new(OffsetDateTime::now_utc()),
            offset: AtomicI64::new(0),
        });
        let live = Arc::new(RecordingLiveness {
            store: FaultLiveness::new(),
            barrier_only: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            recorded: Notify::new(),
        });
        let fixture = JobFixture::seed(pg.db()).await?;
        let leader = elect(&pg, ReaperEpoch::ELECTION_NAME).await?;
        // Test gateways do not run background maintenance. Seed the enforced
        // interval before either replica loads the durable pool state.
        let mut tx = pg.db().pool().begin().await?;
        let fence = ReaperEpoch {
            epoch: leader.epoch(),
        };
        sizing_pools::reconcile(&mut tx, &fence, &[POOL.to_owned()]).await?;
        tx.commit().await?;
        let replica = async || {
            let mut settings = testing::settings();
            settings.lease_duration = serde_json::from_str("\"30m\"")?;
            settings.heartbeat_ttl = serde_json::from_str("\"4s\"")?;
            settings.sizing.pools.insert(
                POOL.into(),
                serde_json::from_value(serde_json::json!({
                    "mode": "enforce",
                    "enforce": ["memory"],
                }))?,
            );
            settings
                .sizing
                .params
                .insert("retry_limit".into(), 3.into());
            let gateway = testing::gateway(
                pg.db().clone(),
                Some(redis.redis().clone()),
                settings,
                clock.clone(),
                live.clone(),
                CancellationToken::new(),
            )
            .await?;
            let server = Loopback::start(gateway.clone()).await?;
            Ok::<_, anyhow::Error>(Replica { gateway, server })
        };
        let (first, second) = tokio::try_join!(replica(), replica())?;
        let mut trace = Self {
            workers: std::array::from_fn(|_| Worker::default()),
            jobs: JOBS.map(|j| (j, Job::default())).collect(),
            replicas: [first, second],
            assignments: Vec::new(),
            commits: HashMap::new(),
            signing: HashMap::new(),
            clock,
            live,
            fixture,
            scheduler: None,
            leader,
            prior_epoch: None,
            pg,
            redis,
        };
        for w in 1..=WORKERS.len() {
            trace.connect(w, w, None, true).await?;
        }
        Ok(trace)
    }

    async fn close(self) {
        let Self {
            workers,
            replicas,
            fixture,
            scheduler,
            leader,
            pg,
            redis,
            ..
        } = self;
        drop((workers, replicas, fixture, scheduler, leader));
        tokio::join!(pg.close(), redis.close());
    }

    async fn step(&mut self, step: &Step) -> Result<()> {
        switch!(step {
            ReplayEnqueue(j: usize, sign: bool) => self.enqueue(j, sign).await?,
            ReplayClaim(j: usize, w: usize) => self.claim(j, w).await?,
            Start(j: usize) => self.start(j).await?,
            Heartbeat(j: usize) => self.beat_job(j, false).await?,
            Renew(j: usize) => self.beat_job(j, true).await?,
            ReplayCommit(j: usize, outcome: String) => self.queue(j, MessageKind::Commit, outcome)?,
            Finish(j: usize) => self.queue(j, MessageKind::Finish, String::new())?,
            ReplayCancel(j: usize, mode: String) => { self.cancel(j, parse_cancel(&mode)?).await?; }
            ReplaySupersede(old: usize, replacement: usize, sign: bool) => {
                if matches!(self.cancel(old, CancelMode::Discard).await?,
                    obsr_db::build::jobs::CancelOutcome::Cancelled)
                {
                    self.enqueue(replacement, sign).await?;
                }
            }
            Drain(w: usize) => self.drain(w).await?,
            ReplayDeliver(j: usize, m: Message) => self.deliver(j, m, Delivery::Take).await?,
            ReplayDuplicate(j: usize, m: Message) => self.deliver(j, m, Delivery::Keep).await?,
            ReplayResourceRetry(j: usize, m: Message, keep: bool) => {
                self.deliver(j, m, Delivery::ResourceRetry { keep }).await?;
            }
            DropMessage(j: usize, m: Message) => {
                ensure!(self.job_mut(j).pending.remove(&m), "dropped unknown message");
            }
            ReplayReap(j: usize) => self.reap(j).await?,
            ReplayGiveUp(j: usize) => self.settle(j, Settle::GiveUp).await?,
            SignSettle(j: usize) => self.sign(j).await?,
            Import(j: usize) => self.settle(j, Settle::Import).await?,
            ImportFail(j: usize) => self.settle(j, Settle::ImportFail).await?,
            WorkerCrash(w: usize) => self.crash(w),
            SessionDrop(w: usize) => { self.workers[w - 1].connection = None; }
            ReplayConnect(w: usize, d: usize, explicit: bool) => {
                self.connect(w, d, None, explicit).await?;
            }
            Reconnect(j: usize) => self.resume(j).await?,
            ClearBadhost(w: usize) => self.clear_badhost(w).await?,
            ReplayCheckBlocked(w: usize) => self.check_badhost_blocked(w).await?,
            ReplayStaleClaim(w: usize) => self.check_stale_claim(w).await?,
            LeaderFailover => self.failover().await?,
            RedisLoss => self.live.store.lose(),
            RedisRecover => self.live.store.recover(),
            Tick => self.tick().await?,
            Idle => {}
        })
    }

    async fn project(&self) -> Result<Projection> {
        let mut pg = self.pg.db().pool().acquire().await?;
        let active = PgBuildJobs.active_jobs(&mut pg).await?;
        let expired = PgBuildJobQueue::new(self.pg.db()).expired_leases(2).await?;
        let mut jobs = BTreeMap::new();
        for (&j, job) in &self.jobs {
            let Some(id) = job.id else {
                jobs.insert(
                    j,
                    JobView {
                        row: Durable {
                            status: "absent".into(),
                            attempt: 0,
                            last_lease: 0,
                            expired: false,
                            worker: 0,
                            cancel: String::new(),
                            committed: false,
                            resource_retries: 0,
                        },
                        accepted: false,
                        informed: String::new(),
                    },
                );
                continue;
            };
            let location = PgBuildJobs
                .locate(&mut pg, id)
                .await?
                .context("missing job")?;
            let inputs = PgBuildJobs
                .dispatch_inputs(&mut pg, id)
                .await?
                .context("missing inputs")?;
            let last_lease = if let Some(lease) = inputs.lease_id.or(location.committed_lease_id) {
                self.assignments
                    .iter()
                    .find(|a| a.lease.lease_id == lease)
                    .context("PostgreSQL contains a lease not observed on the wire")?
                    .token
                    .lease
            } else {
                job.last_lease
            };
            let worker = if let Some(row) = active.iter().find(|a| a.job.id == id) {
                WORKERS
                    .iter()
                    .position(|w| *w == row.worker_id)
                    .context("assignment belongs to an unknown worker")?
                    + 1
            } else {
                0
            };
            let resource_retries = if is_active(location.state) {
                u32::from(
                    PgBuildJobs
                        .retry_context(&mut pg, location.job)
                        .await?
                        .context("active job is missing its retry context")?
                        .state
                        .resource_retries,
                )
            } else {
                // The retry context only exposes active jobs. In this driver,
                // every accepted OOM observation represents a resource requeue.
                let history = telemetry::package_history(
                    &mut pg,
                    &location.target,
                    &location.package_name,
                    ATTEMPT_HISTORY,
                )
                .await?;
                u32::try_from(
                    history
                        .iter()
                        .filter(|row| {
                            row.job.id == id
                                && row.observations.failure_class
                                    == Some(FailureClass::MemoryStrong)
                        })
                        .count(),
                )?
            };
            jobs.insert(
                j,
                JobView {
                    row: Durable {
                        status: location.state.as_str().into(),
                        attempt: location.job.attempt.get(),
                        last_lease,
                        expired: expired.iter().any(|a| a.lease.job.id == id),
                        worker,
                        cancel: cancel_name(location.cancel_mode).into(),
                        committed: location.committed_lease_id.is_some(),
                        resource_retries,
                    },
                    accepted: job.accepted,
                    informed: cancel_name(job.informed).into(),
                },
            );
        }
        Ok(Projection {
            jobs,
            sequence: self.assignments.len(),
            epoch: self.leader.epoch(),
            redis: !matches!(
                self.live.heartbeat(WORKERS[0]).await,
                Heartbeat::Unavailable
            ),
        })
    }

    fn job_mut(&mut self, j: usize) -> &mut Job {
        self.jobs.get_mut(&j).expect("trace names a bounded job")
    }

    fn id(&self, j: usize) -> Result<JobId> {
        self.jobs[&j].id.context("job has not been enqueued")
    }

    fn assignment(&self, j: usize) -> Result<&Assignment> {
        self.jobs[&j]
            .last_lease
            .checked_sub(1)
            .and_then(|index| self.assignments.get(index))
            .context("no assignment observed for this job")
    }

    async fn enqueue(&mut self, j: usize, sign: bool) -> Result<()> {
        let id = self.fixture.enqueue(PACKAGE, sign).await?;
        ensure!(
            self.job_mut(j).id.replace(id).is_none(),
            "duplicate enqueue"
        );
        Ok(())
    }

    fn connection(&self, w: usize) -> Result<&FakeWorker> {
        self.workers[w - 1]
            .connection
            .as_ref()
            .context("worker is offline")
    }

    async fn recv(&mut self, w: usize) -> Result<ToWorker> {
        self.workers[w - 1]
            .connection
            .as_mut()
            .context("worker is offline")?
            .recv()
            .await?
            .context("worker session closed")
    }

    async fn connect(
        &mut self,
        w: usize,
        route: usize,
        resume: Option<JobLease>,
        explicit: bool,
    ) -> Result<()> {
        let worker = &mut self.workers[w - 1];
        worker.connection = None;
        let mut hello = testing::hello(WORKERS[w - 1], 1);
        hello.pool = POOL.into();
        hello.protocol_revision = RESOURCE_PROTOCOL;
        hello.incarnation = explicit.then(|| format!("mbt-process-{}", worker.incarnation));
        let advertised_incarnation = hello.incarnation.clone();
        // Kata meets the default VM policy and can report executor OOM kills.
        hello.sandbox = "kata".into();
        hello.execution_class = v1::ExecutionClass::Kata.into();
        hello.capacity = Some(worker_capacity());
        if let Some(lease) = resume {
            hello.resume.push(v1::ResumeJob {
                job_id: u64::try_from(lease.job.id.get())?,
                attempt: lease.job.attempt.get(),
                lease_id: lease.lease_id.get(),
            });
        }
        let mut client = self.replicas[route - 1].server.client();
        let mut connection =
            FakeWorker::connect(&mut client, testing::WORKER_BEARER, hello).await?;
        let Some(ToWorker::Welcome(welcome)) = timeout(STEP_TIMEOUT, connection.recv()).await??
        else {
            bail!("worker {w} did not receive Welcome");
        };
        ensure!(
            welcome.protocol_revision == RESOURCE_PROTOCOL,
            "unexpected worker protocol revision"
        );
        worker.connection = Some(connection);
        worker.session_id = welcome.session_id;
        worker.advertised_incarnation = advertised_incarnation;
        worker.generation += 1;
        worker.route = route;
        Ok(())
    }

    async fn claim(&mut self, j: usize, w: usize) -> Result<()> {
        self.connection(w)?
            .send(ToGateway::Ready(v1::Ready {
                free_slots: 1,
                free: Some(worker_capacity()),
            }))
            .await?;
        let ToWorker::AssignJob(assign) = self.recv(w).await? else {
            bail!("worker {w} did not receive AssignJob for job {j}");
        };
        let lease = JobLease::from_wire(assign.job_id, assign.attempt, assign.lease_id)?;
        ensure!(
            lease.job.id == self.id(j)?,
            "worker {w} claimed the wrong job"
        );
        self.issue(
            j,
            w,
            lease,
            assign.lease_expires_at,
            assign.capability_token,
        )?;
        self.queue(j, MessageKind::Assign, String::new())?;
        // M1 initializes the lease's heartbeat on claim. The worker supplies
        // that busy report on the real stream, separately from JobStarted.
        self.heartbeat(w, Some(lease), HeartbeatStep::Report).await
    }

    async fn resume(&mut self, j: usize) -> Result<()> {
        let old = self.assignment(j)?;
        let w = old.token.worker;
        let old_lease = old.lease;
        let worker = &self.workers[w - 1];
        self.connect(
            w,
            worker.route,
            Some(old_lease),
            worker.advertised_incarnation.is_some(),
        )
        .await?;
        loop {
            match self.recv(w).await? {
                ToWorker::Drain(_) => {}
                ToWorker::LeaseRenewed(renewed) => {
                    let lease =
                        JobLease::from_wire(renewed.job_id, renewed.attempt, renewed.lease_id)?;
                    ensure!(
                        lease.job == old_lease.job,
                        "handover changed the job or attempt"
                    );
                    return self.issue(
                        j,
                        w,
                        lease,
                        renewed.lease_expires_at,
                        renewed.capability_token,
                    );
                }
                _ => bail!("worker {w} did not receive a resume lease"),
            }
        }
    }

    fn issue(
        &mut self,
        j: usize,
        w: usize,
        lease: JobLease,
        deadline: u64,
        capability: String,
    ) -> Result<()> {
        ensure!(
            self.assignments
                .last()
                .is_none_or(|prior| prior.lease.lease_id.get() < lease.lease_id.get()),
            "new assignment did not advance the PostgreSQL lease sequence"
        );
        ensure!(!capability.is_empty(), "assignment omitted its capability");
        let token = Token {
            attempt: lease.job.attempt.get(),
            lease: self.assignments.len() + 1,
            worker: w,
        };
        self.assignments.push(Assignment {
            lease,
            capability,
            deadline,
            last_renew_at: 0,
            token,
            stream: Some(self.workers[w - 1].generation),
        });
        let job = self.job_mut(j);
        job.last_lease = token.lease;
        job.lease_ticks = LEASE_TICKS;
        Ok(())
    }

    async fn start(&self, j: usize) -> Result<()> {
        let a = self.assignment(j)?;
        let w = a.token.worker;
        self.connection(w)?
            .send(ToGateway::JobStarted(v1::JobStarted {
                job_id: u64::try_from(a.lease.job.id.get())?,
                attempt: a.token.attempt,
                slot: 0,
            }))
            .await?;
        self.heartbeat(w, None, HeartbeatStep::Barrier).await
    }

    async fn heartbeat(&self, w: usize, busy: Option<JobLease>, step: HeartbeatStep) -> Result<()> {
        let _barrier = match step {
            HeartbeatStep::Report => None,
            HeartbeatStep::Barrier => {
                self.live.barrier_only.store(true, Ordering::Relaxed);
                Some(Barrier(&self.live.barrier_only))
            }
        };
        let generation = self.live.generation.load(Ordering::Acquire);
        let mut heartbeat = v1::Heartbeat::default();
        if let Some(lease) = busy {
            heartbeat.slots.push(v1::SlotStatus {
                slot: 0,
                state: v1::SlotState::Busy.into(),
                job_id: u64::try_from(lease.job.id.get())?,
                attempt: lease.job.attempt.get(),
            });
        }
        self.connection(w)?
            .send(ToGateway::Heartbeat(heartbeat))
            .await?;
        while self.live.generation.load(Ordering::Acquire) == generation {
            self.live.recorded.notified().await;
        }
        Ok(())
    }

    async fn beat_job(&mut self, j: usize, renew: bool) -> Result<()> {
        let a = self.assignment(j)?;
        let (w, lease, deadline) = (a.token.worker, a.lease, a.deadline);
        if !renew {
            return self.heartbeat(w, Some(lease), HeartbeatStep::Report).await;
        }
        let clock = self.clock.clone();
        let due = (i64::try_from(deadline)? - i64::try_from(LEASE.as_secs() / 2)?)
            .max(a.last_renew_at + 1);
        let _shift = clock.shift(due - clock.time.now().unix_timestamp());
        self.heartbeat(w, Some(lease), HeartbeatStep::Barrier)
            .await?;
        self.assignments[self.jobs[&j].last_lease - 1].last_renew_at = due;
        let location = self.locate(j).await?;
        if let Some(mode) = location.cancel_mode {
            // The actor already sent the observed CancelJob on the request
            // step. It does not send it again when that same mode is known.
            return self.queue(j, MessageKind::Renew, cancel_name(Some(mode)).into());
        }
        loop {
            match self.recv(w).await? {
                ToWorker::LeaseRenewed(reply) => {
                    let renewed = JobLease::from_wire(reply.job_id, reply.attempt, reply.lease_id)?;
                    ensure!(
                        renewed == lease && reply.lease_expires_at >= deadline,
                        "renewal changed the token or shortened the lease"
                    );
                    let assignment = &mut self.assignments[self.jobs[&j].last_lease - 1];
                    assignment.deadline = reply.lease_expires_at;
                    self.job_mut(j).lease_ticks = LEASE_TICKS;
                    return self.queue(j, MessageKind::Renew, String::new());
                }
                ToWorker::CancelJob(_) | ToWorker::Drain(_) => {}
                _ => bail!("unexpected renewal response for job {j}"),
            }
        }
    }

    async fn locate(&self, j: usize) -> Result<obsr_db::build::jobs::JobLocation> {
        let mut conn = self.pg.db().pool().acquire().await?;
        PgBuildJobs
            .locate(&mut conn, self.id(j)?)
            .await?
            .context("missing job")
    }

    async fn cancel(
        &mut self,
        j: usize,
        mode: CancelMode,
    ) -> Result<obsr_db::build::jobs::CancelOutcome> {
        let location = self.locate(j).await?;
        let mut tx = self.pg.db().pool().begin().await?;
        let outcome = PgBuildJobs
            .cancel(&mut tx, &self.fixture.epoch, location.job, mode)
            .await?;
        tx.commit().await?;
        if let obsr_db::build::jobs::CancelOutcome::Requested {
            mode,
            changed: true,
        } = outcome
        {
            let assignment = self.assignment(j)?;
            let w = assignment.token.worker;
            if self.held_by_stream(assignment) {
                let job = location.job;
                loop {
                    match self.recv(w).await? {
                        ToWorker::CancelJob(reply) if matches_cancel(&reply, job, Some(mode)) => {
                            break;
                        }
                        ToWorker::CancelJob(_) | ToWorker::Drain(_) => {}
                        _ => bail!("expected cancellation for job {j}"),
                    }
                }
            }
            self.queue(j, MessageKind::Cancel, cancel_name(Some(mode)).into())?;
        }
        Ok(outcome)
    }

    async fn drain(&mut self, w: usize) -> Result<()> {
        let mut tx = self.pg.db().pool().begin().await?;
        ensure!(
            PgWorkers
                .set_disabled(
                    &mut tx,
                    WORKERS[w - 1],
                    WorkerAvailability::Disabled {
                        reason: Some("model drain"),
                    }
                )
                .await?,
            "worker was not disabled"
        );
        tx.commit().await?;
        let clock = self.clock.clone();
        let now = clock.time.now().unix_timestamp();
        let last_check = self
            .assignments
            .iter()
            .filter(|a| a.token.worker == w)
            .map(|a| a.last_renew_at)
            .fold(now, i64::max);
        let _shift = clock.shift(last_check + 61 - now);
        self.heartbeat(w, None, HeartbeatStep::Barrier).await?;
        loop {
            match self.recv(w).await? {
                ToWorker::Drain(_) => return Ok(()),
                ToWorker::CancelJob(_) => {}
                _ => bail!("worker {w} did not receive Drain"),
            }
        }
    }

    fn queue(&mut self, j: usize, kind: MessageKind, payload: String) -> Result<()> {
        let token = self.assignment(j)?.token;
        ensure!(
            self.job_mut(j).pending.insert(Message {
                kind,
                token,
                payload
            }),
            "queued the same wire message twice"
        );
        Ok(())
    }

    async fn deliver(&mut self, j: usize, message: Message, delivery: Delivery) -> Result<()> {
        let a = self
            .assignments
            .get(message.token.lease - 1)
            .context("unknown wire token")?;
        ensure!(
            a.token == message.token && a.lease.job.id == self.id(j)?,
            "wire token mismatch"
        );
        let original_stream = self.held_by_stream(a);
        let keep = matches!(
            delivery,
            Delivery::Keep | Delivery::ResourceRetry { keep: true }
        );
        {
            let job = self.job_mut(j);
            let existed = if keep {
                job.pending.contains(&message)
            } else {
                job.pending.remove(&message)
            };
            ensure!(existed, "delivered unknown wire message");
        }
        match message.kind {
            MessageKind::Commit => {
                self.commit(
                    j,
                    &message,
                    matches!(delivery, Delivery::ResourceRetry { .. }),
                )
                .await?;
            }
            MessageKind::Finish => {
                // A stale frame from a closed stream cannot be sent using its replacement.
                if original_stream {
                    self.finish(message.token, false).await?;
                    if !is_active(self.locate(j).await?.state) {
                        self.job_mut(j).retire();
                    }
                }
            }
            // Outbound messages were read from the loopback stream when sent;
            // model delivery just makes them visible to the scripted worker.
            MessageKind::Assign | MessageKind::Cancel | MessageKind::Renew => {
                let job = self.job_mut(j);
                if original_stream && job.last_lease == message.token.lease && job.lease_ticks > 0 {
                    if message.kind == MessageKind::Assign {
                        job.accepted = true;
                    } else if job.accepted && !message.payload.is_empty() {
                        let mode = parse_cancel(&message.payload)?;
                        job.informed =
                            Some(job.informed.map_or(mode, |prior| prior.stronger(mode)));
                    }
                }
            }
        }
        Ok(())
    }

    async fn clear_badhost(&self, w: usize) -> Result<()> {
        let mut tx = self.pg.db().pool().begin().await?;
        ensure!(
            PgWorkers
                .clear_badhost(&mut tx, WORKERS[w - 1])
                .await?
                .is_some(),
            "cannot clear badhost for an unregistered worker"
        );
        tx.commit().await?;
        Ok(())
    }

    async fn check_badhost_blocked(&self, w: usize) -> Result<()> {
        let incarnation = self.workers[w - 1].advertised_incarnation.clone();
        // The trace has one scheduled job. Probe the real queue instead of
        // waiting on a stream that has no negative assignment response.
        ensure!(
            self.probe_claim(w, incarnation).await?.is_empty(),
            "badhost worker {w} could still claim the job"
        );
        Ok(())
    }

    async fn check_stale_claim(&self, w: usize) -> Result<()> {
        let prior = self.workers[w - 1]
            .incarnation
            .checked_sub(1)
            .context("worker has not restarted")?;
        ensure!(
            matches!(
                self.probe_claim(w, Some(format!("mbt-process-{prior}")))
                    .await,
                Err(BuildError::Fenced)
            ),
            "stale worker incarnation was not fenced"
        );
        Ok(())
    }

    async fn probe_claim(
        &self,
        w: usize,
        incarnation: Option<String>,
    ) -> Result<Vec<Claim<BuildAssignment>>, BuildError> {
        let selector = BuildJobSelector {
            arch: self.fixture.target.arch.clone(),
            host_arch: self.fixture.target.arch.clone(),
            session_id: self.workers[w - 1].session_id.clone(),
            worker_incarnation: incarnation,
        };
        PgBuildJobQueue::new(self.pg.db())
            .claim(&selector, 1, LEASE, WORKERS[w - 1])
            .await
    }

    fn crash(&mut self, w: usize) {
        let worker = &mut self.workers[w - 1];
        worker.connection = None;
        worker.incarnation += 1;
        for job in self.jobs.values_mut() {
            if job
                .last_lease
                .checked_sub(1)
                .is_some_and(|index| self.assignments[index].token.worker == w)
            {
                job.clear_worker();
            }
        }
    }

    fn held_by_stream(&self, assignment: &Assignment) -> bool {
        let worker = &self.workers[assignment.token.worker - 1];
        worker.connection.is_some() && assignment.stream == Some(worker.generation)
    }

    async fn finish(&mut self, token: Token, committed: bool) -> Result<()> {
        let w = token.worker;
        let lease = self.assignments[token.lease - 1].lease;
        self.connection(w)?
            .send(ToGateway::JobFinished(v1::JobFinished {
                job_id: u64::try_from(lease.job.id.get())?,
                attempt: lease.job.attempt.get(),
                outcome: v1::JobOutcome::Failed.into(),
                committed,
            }))
            .await?;
        // The actor drops the assignment even when lease expiry fences the release.
        self.assignments[token.lease - 1].stream = None;
        self.heartbeat(w, None, HeartbeatStep::Barrier).await
    }

    async fn commit(&mut self, j: usize, message: &Message, resource_retry: bool) -> Result<()> {
        let a = &self.assignments[message.token.lease - 1];
        let lease = a.lease;
        let w = a.token.worker;
        let location = self.locate(j).await?;
        let job = &self.jobs[&j];
        let outcome = match message.payload.as_str() {
            "succeeded" => v1::JobOutcome::Succeeded,
            "failed" => v1::JobOutcome::Failed,
            "badhost" => v1::JobOutcome::Badhost,
            _ => bail!("unexpected commit outcome"),
        };
        let prior = self
            .commits
            .get(&message.token.lease)
            .filter(|commit| commit.outcome == outcome);
        let expected = if location.committed_lease_id == Some(lease.lease_id) && prior.is_some() {
            Some(v1::CommitResultStatus::AlreadyCommitted)
        } else if job.last_lease == message.token.lease
            && job.lease_ticks > 0
            && is_active(location.state)
            && matches!(
                (location.cancel_mode, message.payload.as_str()),
                (None, _)
                    | (Some(CancelMode::Kill), "failed")
                    | (Some(CancelMode::BadHost), "badhost")
            )
        {
            Some(v1::CommitResultStatus::Accepted)
        } else {
            None
        };
        // Repeat the exact telemetry on duplicate and delayed deliveries.
        let oom = resource_retry || prior.is_some_and(|commit| commit.oom);
        let request = testing::rpc_request(
            v1::CommitResultRequest {
                job_id: u64::try_from(lease.job.id.get())?,
                attempt: lease.job.attempt.get(),
                lease_id: lease.lease_id.get(),
                outcome: outcome.into(),
                files: Vec::new(),
                telemetry: oom.then(|| v1::ResourceTelemetry {
                    oom_kills: Some(1),
                    ..v1::ResourceTelemetry::default()
                }),
                boot_failure: None,
                yocto_output: None,
            },
            testing::WORKER_BEARER,
            Some(&a.capability),
        )?;
        let result = self.replicas[self.workers[w - 1].route - 1]
            .server
            .client()
            .commit_result(request)
            .await;
        if let Some(expected) = expected {
            ensure!(
                result?.into_inner().status == i32::from(expected),
                "wrong CommitResult state for job {j}: expected {expected:?}"
            );
            if expected == v1::CommitResultStatus::Accepted {
                self.commits
                    .insert(message.token.lease, Commit { outcome, oom });
                self.job_mut(j).retire();
                if outcome == v1::JobOutcome::Badhost {
                    self.job_mut(j).badhosts[w - 1] = BADHOST_TICKS;
                }
                if self.held_by_stream(&self.assignments[message.token.lease - 1]) {
                    self.finish(message.token, true).await?;
                }
            }
        } else {
            ensure!(
                matches!(result, Err(error) if error.code() == tonic::Code::FailedPrecondition),
                "stale or cancelled commit did not receive FAILED_PRECONDITION for job {j}"
            );
        }
        Ok(())
    }

    async fn tick(&mut self) -> Result<()> {
        self.clock.time.advance(TICK);
        for job in self.jobs.values_mut() {
            let Some(id) = job.id else { continue };
            if job.lease_ticks > 0 {
                job.lease_ticks -= 1;
                if job.lease_ticks == 0 {
                    expire_build_job_lease(self.pg.db().pool(), id).await?;
                }
            }
            for (w, ticks) in WORKERS.into_iter().zip(&mut job.badhosts) {
                if *ticks > 0 {
                    *ticks -= 1;
                    if *ticks == 0 {
                        ensure!(
                            expire_build_job_badhost(self.pg.db().pool(), id, w).await?,
                            "missing persisted badhost penalty on job {id:?}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    async fn failover(&mut self) -> Result<()> {
        let scheduler = SchedulerEpoch::election_name(&self.fixture.target.arch);
        for name in [ReaperEpoch::ELECTION_NAME, scheduler.as_str()] {
            ensure!(
                terminate_advisory_lock_holder(&self.pg, "leader", name)
                    .await?
                    .is_some(),
                "no leader to fail over for {name}"
            );
        }
        self.prior_epoch = Some(self.leader.epoch());
        self.leader = elect(&self.pg, ReaperEpoch::ELECTION_NAME).await?;
        let leader = elect(&self.pg, &scheduler).await?;
        self.fixture.epoch.epoch = leader.epoch();
        self.scheduler = Some(leader);
        Ok(())
    }

    async fn reap(&mut self, j: usize) -> Result<()> {
        let gateway = &self.replicas[1].gateway;
        if let Some(epoch) = self.prior_epoch {
            let result = reaper::tick(gateway, &ReaperEpoch { epoch }).await;
            ensure!(
                matches!(result, Err(BuildError::Fenced)),
                "stale epoch was not fenced"
            );
        }
        reaper::tick(
            gateway,
            &ReaperEpoch {
                epoch: self.leader.epoch(),
            },
        )
        .await?;
        let state = self.locate(j).await?.state;
        if !is_active(state) {
            self.job_mut(j).retire();
            // Both requeue and cancellation free the modeled worker slot.
            let a = self.assignment(j)?;
            if self.held_by_stream(a) {
                self.finish(a.token, false).await?;
            }
        }
        Ok(())
    }

    async fn sign(&mut self, j: usize) -> Result<()> {
        let job = self.locate(j).await?.job;
        let queue = PgSignTaskQueue::new(self.pg.db());
        if !self.signing.contains_key(&job.id) {
            for claim in queue
                .claim(&self.fixture.repo_shard_id, 2, LEASE, "mbt-signer")
                .await?
            {
                self.signing.insert(claim.item.job_id, claim);
            }
        }
        let claim = self
            .signing
            .remove(&job.id)
            .context("missing signing task")?;
        ensure!(
            claim.item.job_attempt == job.attempt,
            "signer claimed the wrong attempt"
        );
        queue
            .complete(
                &claim,
                SignOutcome::Succeeded {
                    key_fingerprint: "0123456789abcdef0123456789abcdef01234567",
                },
            )
            .await?;
        Ok(())
    }

    async fn settle(&self, j: usize, action: Settle) -> Result<()> {
        let db = self.pg.db();
        let job = self.locate(j).await?.job;
        let mut tx = db.pool().begin().await?;
        if matches!(action, Settle::Import | Settle::ImportFail) {
            let claims = PgBuildJobs
                .claim_imports(&mut tx, self.fixture.repo_shard_id, 2)
                .await?;
            ensure!(
                claims.iter().any(|claim| claim.job == job),
                "missing import task"
            );
        }
        match action {
            Settle::GiveUp => {
                let exhausted = PgBuildJobs
                    .exhausted(&mut tx, &self.fixture.target.arch, 2)
                    .await?;
                ensure!(
                    exhausted.contains(&job),
                    "scheduler did not report an exhausted job"
                );
                PgBuildJobs
                    .mark_failed(
                        &mut tx,
                        job,
                        FailureStage::Scheduling(&self.fixture.epoch),
                        "attempt limit reached",
                    )
                    .await?;
            }
            Settle::Import => PgBuildJobs.mark_imported(&mut tx, job).await?,
            Settle::ImportFail => {
                PgBuildJobs
                    .mark_failed(&mut tx, job, FailureStage::Import, "model import failure")
                    .await?
            }
        }
        tx.commit().await?;
        Ok(())
    }
}

enum Settle {
    GiveUp,
    Import,
    ImportFail,
}

enum HeartbeatStep {
    Report,
    Barrier,
}

// Reporting actions are visited explicitly by the model; synthetic FIFO
// barriers must not accidentally refresh their heartbeat TTL.
struct Barrier<'liveness>(&'liveness AtomicBool);

impl Drop for Barrier<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

fn worker_capacity() -> v1::ResourceVector {
    // Leave room for three successive increases in the default memory grant.
    v1::ResourceVector {
        cpu_millis: 4_000,
        memory_bytes: 64 << 30,
        disk_bytes: 128 << 30,
    }
}

async fn elect(pg: &TestDb, name: &str) -> Result<Leadership> {
    LeaderElector::new(pg.db())
        .acquire(name, "dispatch-mbt")
        .await?
        .with_context(|| format!("cannot elect leader for {name}"))
}

fn matches_cancel(reply: &v1::CancelJob, job: JobAttempt, mode: Option<CancelMode>) -> bool {
    let wire = match mode {
        Some(CancelMode::Kill) => v1::CancelMode::Kill,
        Some(CancelMode::Discard) => v1::CancelMode::Discard,
        Some(CancelMode::BadHost) => v1::CancelMode::Badhost,
        None => return false,
    };
    u64::try_from(job.id.get()) == Ok(reply.job_id)
        && job.attempt.get() == reply.attempt
        && reply.mode == i32::from(wire)
}

fn parse_cancel(mode: &str) -> Result<CancelMode> {
    Ok(match mode {
        "kill" => CancelMode::Kill,
        "discard" => CancelMode::Discard,
        "badhost" => CancelMode::BadHost,
        _ => bail!("unknown cancellation mode {mode}"),
    })
}

fn cancel_name(mode: Option<CancelMode>) -> &'static str {
    match mode {
        Some(CancelMode::Kill) => "kill",
        Some(CancelMode::Discard) => "discard",
        Some(CancelMode::BadHost) => "badhost",
        None => "",
    }
}

fn is_active(state: BuildJobState) -> bool {
    matches!(state, BuildJobState::Dispatched | BuildJobState::Building)
}
