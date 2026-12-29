use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildAssignment, BuildJobRepository, BuildJobState, CancelMode, JobAttempt, JobLease,
    PgBuildJobs, YoctoClaim,
};
use obsr_db::build::workers::{
    PgWorkers, Worker, WorkerHello, WorkerRepository, next_component_registration,
};
use obsr_db::build::{policies, reservations};
use obsr_db::events::{self, NewEvent};
use obsr_db::lease::Claim;
use obsr_db::wakeup::{Topic, WakeupBus};
use obsr_db::yocto::results;
use obsr_model::events::{EventPayload, RepoScanV1};
use obsr_model::types::{
    Arch, ExecutionClass, IsolationPolicy, JobId, ResourceGrant, ResourceVector, SizingMode,
};
use obsr_model::xml::BuildInfo;
use obsr_proto::recipe_check;
use obsr_proto::worker::v1::session_request::Message as Request;
use obsr_proto::worker::v1::session_response::Message as Response;
use obsr_proto::worker::v1::{
    self as wire, AssignJob, CancelJob, Drain, Heartbeat, JobFinished, JobProgress, JobStarted,
    LeaseRenewed, Ready, RejectJob, RejectReason, SessionRequest, SessionResponse, SlotState,
    Sysrq, UpgradeRequired, Welcome,
};
use obsr_proto::yocto::check_assign;
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, YOCTO_PROTOCOL_REVISION,
};
use time::OffsetDateTime;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{self as timer, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::{Status, Streaming};
use uuid::Uuid;

use crate::auth::Identity;
use crate::dispatch::{Admission, ClaimResult, Offer, Scan, SessionClaims};
use crate::lease::resume::Action;
use crate::lease::{self, Event, Phase};
use crate::liveness::{Readiness, record_readiness};
use crate::matching::JobLane;
use crate::wakeup::{self, Hint};
use crate::{
    Gateway, capability, inputs, logs, matching, pesign, unavailable, yocto, yocto_progress,
};

use super::worker_build;

const HELLO_TIMEOUT: Duration = Duration::from_secs(15);
const REGISTRATION_INTERVAL: Duration = Duration::from_secs(60);
const IDLE_POLL: Duration = Duration::from_secs(30);
const OUTBOX_CAPACITY: usize = 16;

type Outbox = mpsc::Sender<Result<SessionResponse, Status>>;

/// Opens an authenticated control stream and starts its worker session.
///
/// # Errors
///
/// Returns an error if the dispatcher is shutting down or authentication has expired.
/// Errors after opening the stream are sent as its terminal status.
pub async fn open(
    gateway: Gateway,
    identity: Identity,
    stream: Streaming<SessionRequest>,
) -> Result<ReceiverStream<Result<SessionResponse, Status>>, Status> {
    if gateway.0.shutdown.is_cancelled() {
        return Err(Status::unavailable("dispatcher is shutting down"));
    }
    let now = gateway.0.clock.now();
    if identity.expires_at <= now {
        return Err(Status::unauthenticated("worker access token expired"));
    }

    let session = Uuid::new_v4();
    let (expires, claim_until) = deadlines(
        Instant::now(),
        gateway.0.settings.max_connection_age.as_std(),
        (identity.expires_at - now).unsigned_abs(),
        gateway.0.settings.heartbeat_interval(),
        session.as_bytes()[0],
    );
    let stop = gateway.0.shutdown.child_token();
    let (outbox, receive) = mpsc::channel(OUTBOX_CAPACITY + 1);
    let connection = Connection {
        gateway,
        identity,
        stream,
        session,
        claim_until,
    };
    tokio::spawn(async move {
        // Keep room for terminal status even if the peer stops reading controls.
        let Ok(terminal) = outbox.reserve().await else {
            return;
        };
        let gateway = connection.gateway.clone();
        let mut session_buf = Uuid::encode_buffer();
        let session_id: &str = connection
            .session
            .hyphenated()
            .encode_lower(&mut session_buf);
        let mut registered = None;
        let result = tokio::select! {
            biased;
            () = stop.cancelled() => Err(Status::unavailable("worker session superseded or dispatcher shutting down")),
            () = timer::sleep_until(expires) => Err(Status::unavailable("worker session expired")),
            result = connection.serve(&outbox, &stop, session_id, &mut registered) => result,
        };
        // The transport can close before the last Ready is read, and stop or
        // expiry can cancel serve. Revoke only this registration after it stops.
        if let Some((profile, generation)) = registered {
            record_readiness(
                gateway.0.redis.as_ref(),
                &profile.worker_id,
                Readiness {
                    session: session_id,
                    generation,
                    accepting: false,
                },
                gateway.0.settings.heartbeat_ttl.as_std(),
            )
            .await;
        }
        if let Err(status) = result {
            terminal.send(Err(status));
        }
    });
    Ok(ReceiverStream::new(receive))
}

fn deadlines(
    start: Instant,
    connection_age: Duration,
    token_remaining: Duration,
    heartbeat: Duration,
    random: u8,
) -> (Instant, Instant) {
    let life = jitter(connection_age, random).min(token_remaining);
    let expires = start.checked_add(life).unwrap_or(start);
    let claim_until = start
        .checked_add(life.saturating_sub(heartbeat))
        .unwrap_or(start);
    (expires, claim_until.min(expires))
}

fn jitter(duration: Duration, random: u8) -> Duration {
    let adjustment = (duration / 1280) * u32::from(random.abs_diff(128));
    if random < 128 {
        duration - adjustment
    } else {
        duration.saturating_add(adjustment)
    }
}

struct Connection {
    gateway: Gateway,
    identity: Identity,
    stream: Streaming<SessionRequest>,
    session: Uuid,
    claim_until: Instant,
}

impl Connection {
    async fn serve(
        mut self,
        outbox: &Outbox,
        stop: &CancellationToken,
        session_id: &str,
        registered: &mut Option<(Arc<WorkerHello>, i64)>,
    ) -> Result<(), Status> {
        let first = timer::timeout(HELLO_TIMEOUT, self.stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("worker did not send Hello"))??;
        let Some(Request::Hello(mut hello)) = first.and_then(|message| message.message) else {
            return Err(Status::invalid_argument(
                "expected Hello as the first worker message",
            ));
        };
        if hello.protocol_revision == 0 {
            return send(
                outbox,
                Response::UpgradeRequired(UpgradeRequired {
                    minimum_worker_version: "1".into(),
                    message: "worker protocol revision 1 or newer is required".into(),
                }),
            )
            .await;
        }
        hello.protocol_revision = YOCTO_PROTOCOL_REVISION.min(hello.protocol_revision);
        let profile = Arc::new(
            matching::profile(&hello)
                .ok_or_else(|| Status::invalid_argument("invalid worker Hello"))?,
        );
        let resumes = lease::resume::select(hello.resume, profile.slots)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let gateway = &self.gateway;
        let hints = gateway.0.registry.subscribe();
        let registration = gateway
            .0
            .registry
            .enter(&profile.worker_id, self.session, stop.clone());
        let mut tx = gateway.0.db.pool().begin().await.map_err(unavailable)?;
        PgWorkers
            .register(&mut tx, &profile, &self.identity.subject)
            .await
            .map_err(|error| match error {
                BuildError::Conflict => {
                    Status::permission_denied("worker ID belongs to another subject")
                }
                BuildError::InvalidInput => Status::invalid_argument("invalid worker registration"),
                other => unavailable(other),
            })?;
        PgWorkers
            .register_incarnation(&mut tx, &profile.worker_id, hello.incarnation.as_deref())
            .await
            .map_err(|error| match error {
                BuildError::InvalidInput => Status::invalid_argument("invalid worker incarnation"),
                other => unavailable(other),
            })?;
        let worker = PgWorkers
            .get(&mut tx, &profile.worker_id)
            .await
            .map_err(unavailable)?
            .ok_or_else(|| Status::unavailable("worker registration unavailable"))?;
        gateway
            .0
            .bus
            .notify(
                &mut tx,
                Topic::Dispatch,
                &wakeup::registration(&profile.worker_id, self.session),
            )
            .await
            .map_err(unavailable)?;
        let build_registration = next_component_registration(&mut tx, &profile.worker_id)
            .await
            .map_err(unavailable)?;
        registration.before_commit();
        tx.commit().await.map_err(unavailable)?;
        *registered = Some((Arc::clone(&profile), build_registration));
        registration.after_commit();

        record_readiness(
            gateway.0.redis.as_ref(),
            &profile.worker_id,
            Readiness {
                session: session_id,
                generation: build_registration,
                accepting: false,
            },
            gateway.0.settings.heartbeat_ttl.as_std(),
        )
        .await;
        let build_heartbeat = gateway.0.redis.as_ref().map(|redis| {
            worker_build::publish(
                redis.clone(),
                profile.worker_id.clone(),
                build_registration,
                session_id.to_owned(),
                worker_build::metadata(&hello.worker_version, hello.git_commit, hello.crates),
            )
        });
        send(
            outbox,
            Response::Welcome(Welcome {
                session_id: session_id.to_owned(),
                protocol_revision: profile.protocol_revision,
                heartbeat_interval: u32::try_from(
                    gateway.0.settings.heartbeat_interval().as_secs(),
                )
                .unwrap_or(u32::MAX),
            }),
        )
        .await?;

        let claims = SessionClaims::new(
            gateway,
            profile.clone(),
            session_id,
            hello.incarnation,
            self.claim_until,
        );
        let mut actor = Actor {
            gateway,
            outbox,
            profile,
            session_id,
            generation: build_registration,
            stop,
            claims,
            claim_until: self.claim_until,
            auth_until: self.identity.expires_at,
            assignments: HashMap::new(),
            credits: 0,
            free: ResourceVector::default(),
            awaiting_resolution: None,
            accepting: false,
            drained: false,
            registration_checked: gateway.0.clock.now(),
            build_heartbeat,
        };
        actor.resume(resumes).await?;
        actor.availability(worker).await?;
        actor
            .run(self.stream, hints, self.session.as_bytes()[1])
            .await
    }
}

struct Actor<'session> {
    gateway: &'session Gateway,
    outbox: &'session Outbox,
    profile: Arc<WorkerHello>,
    session_id: &'session str,
    generation: i64,
    stop: &'session CancellationToken,
    claims: SessionClaims,
    claim_until: Instant,
    auth_until: OffsetDateTime,
    assignments: HashMap<JobId, Assignment>,
    credits: u32,
    free: ResourceVector,
    // Credit stays at zero until a Ready follows this assignment's resolution.
    awaiting_resolution: Option<JobId>,
    accepting: bool,
    drained: bool,
    registration_checked: OffsetDateTime,
    build_heartbeat: Option<watch::Sender<()>>,
}

struct Assignment {
    lease: JobLease,
    deadline: OffsetDateTime,
    grants: capability::Grants,
    phase: Phase,
    sent_assign: bool,
    cancel: Option<CancelMode>,
    last_seen: Option<i64>,
    progress: Option<Box<YoctoProgress>>,
}

impl Assignment {
    fn request_cancel(&mut self, mode: CancelMode) -> Option<CancelMode> {
        let strongest = self.cancel.map_or(mode, |old| lease::merge(old, mode));
        if self.cancel == Some(strongest) {
            return None;
        }
        self.cancel = Some(strongest);
        if let Some(progress) = &mut self.progress {
            progress.publication = None;
        }
        Some(strongest)
    }
}

struct YoctoProgress {
    units: HashSet<String>,
    sequence: Option<u64>,
    sstate: Option<yocto_progress::Sstate>,
    publication: Option<yocto_progress::Publication>,
}

impl YoctoProgress {
    fn new(units: impl IntoIterator<Item = String>) -> Self {
        Self {
            units: units.into_iter().collect(),
            sequence: None,
            sstate: None,
            publication: None,
        }
    }

    fn record(
        &mut self,
        expected: JobLease,
        report: JobProgress,
    ) -> Option<yocto_progress::Sample> {
        if lease::from_wire(report.job_id, report.attempt, report.lease_id) != Some(expected)
            || report.completed > report.total
            || self.sequence.is_some_and(|last| report.sequence <= last)
            || !self.units.contains(&report.unit)
        {
            return None;
        }
        self.sequence = Some(report.sequence);
        let sstate = report
            .sstate_hits
            .zip(report.sstate_queries)
            .map(|(hits, queries)| yocto_progress::Sstate { hits, queries })
            .filter(|new| {
                new.hits <= new.queries
                    && self
                        .sstate
                        .is_none_or(|old| new.hits >= old.hits && new.queries >= old.queries)
            });
        if let Some(sstate) = sstate {
            self.sstate = Some(sstate);
        }
        Some(yocto_progress::Sample {
            unit: report.unit,
            sequence: report.sequence,
            completed: report.completed,
            total: report.total,
            sstate,
        })
    }
}

// Only repeatable operations may defer a database failure. Keep protocol
// errors (including signing and stream failures) distinct even if unavailable.
enum MaintenanceError {
    Database(BuildError),
    Fatal(Status),
}

impl From<Status> for MaintenanceError {
    fn from(status: Status) -> Self {
        Self::Fatal(status)
    }
}

impl From<BuildError> for MaintenanceError {
    fn from(error: BuildError) -> Self {
        match error {
            BuildError::Database(_) => Self::Database(error),
            other => Self::Fatal(unavailable(other)),
        }
    }
}

impl Actor<'_> {
    fn defer_or_fail(&mut self, error: MaintenanceError) -> Result<(), Status> {
        match error {
            MaintenanceError::Database(error) => {
                tracing::warn!(%error, "deferring worker database operations");
                self.claims.defer();
                Ok(())
            }
            MaintenanceError::Fatal(status) => Err(status),
        }
    }

    async fn claim_completed(&mut self, result: ClaimResult) -> Result<(), Status> {
        match result {
            ClaimResult::Completed(Ok(result)) => {
                self.claims.db_succeeded();
                // A scan already underway can commit after a Ready changes the
                // budget. Keep slot-only delivery semantics, but don't pass a
                // resource-priced claim that no longer fits the latest Ready.
                if let Scan::Assigned(claim, admission) = result {
                    if self.drained
                        || admission.required().is_some_and(|required| {
                            (self.can_claim() && self.credits == 0)
                                || !lease::fits(required, self.free)
                        })
                    {
                        self.release(claim.lease(), None).await?;
                    } else {
                        match claim {
                            Offer::Package {
                                claim,
                                arch,
                                requires_kvm,
                            } => self.assign(claim, &arch, requires_kvm, admission).await?,
                            Offer::Yocto(claim) => self.assign_yocto(claim, admission).await?,
                        }
                    }
                }
            }
            ClaimResult::Completed(Err(error)) => self.defer_or_fail(error.into())?,
            ClaimResult::Deferred => self.claims.defer(),
            ClaimResult::Skipped => {}
        }
        Ok(())
    }

    async fn run(
        &mut self,
        mut stream: Streaming<SessionRequest>,
        mut hints: broadcast::Receiver<Hint>,
        poll_jitter: u8,
    ) -> Result<(), Status> {
        let now = Instant::now();
        let mut registration =
            timer::interval_at(now + REGISTRATION_INTERVAL, REGISTRATION_INTERVAL);
        registration.set_missed_tick_behavior(timer::MissedTickBehavior::Skip);
        let poll_delay = jitter(IDLE_POLL, poll_jitter);
        let poll = timer::sleep(poll_delay);
        tokio::pin!(poll);
        let mut before_cutoff = Instant::now() < self.claim_until;
        let mut refresh = false;
        let mut resync = false;

        loop {
            if before_cutoff && Instant::now() >= self.claim_until {
                before_cutoff = false;
                self.credits = 0;
                self.claims.pause();
                self.set_accepting(false).await;
            }
            if self.gateway.0.clock.now() >= self.auth_until {
                return Err(Status::unavailable("worker session expired"));
            }
            if refresh && self.claims.retry_at().is_none() {
                match self.refresh_availability().await {
                    Ok(()) => refresh = false,
                    Err(error) => self.defer_or_fail(error)?,
                }
            }
            if resync && self.claims.retry_at().is_none() {
                match self.resync().await {
                    Ok(()) => resync = false,
                    Err(error) => self.defer_or_fail(error)?,
                }
            }
            let retry_at = self.claims.retry_at();
            let rescan_at = if retry_at.is_none() && self.credits > 0 && self.can_claim() {
                self.claims.schedule(self.gateway, self.free);
                self.claims.rescan_at()
            } else {
                None
            };
            tokio::select! {
                () = timer::sleep_until(self.claim_until), if before_cutoff => {}
                // Do not interrupt an availability write on disconnect after Ready.
                () = self.outbox.closed() => return Ok(()),
                () = timer::sleep_until(retry_at.unwrap_or(self.claim_until)), if retry_at.is_some() => {
                    self.claims.retry_ready();
                }
                () = timer::sleep_until(rescan_at.unwrap_or(self.claim_until)), if rescan_at.is_some() => {}
                _ = registration.tick() => refresh = true,
                () = &mut poll, if self.credits > 0 && self.can_claim() => {
                    self.claims.wake();
                    poll.as_mut().reset(Instant::now() + poll_delay);
                }
                claimed = self.claims.result() => self.claim_completed(claimed).await?,
                message = stream.message() => {
                    let Some(message) = message? else { return Ok(()) };
                    match message.message {
                        Some(Request::Ready(ready)) => self.ready(ready).await,
                        Some(Request::JobStarted(started)) => self.started(started).await?,
                        Some(Request::JobFinished(finished)) => self.finished(finished).await?,
                        Some(Request::JobProgress(progress)) if self.supports_yocto() => {
                            self.progress(progress);
                        }
                        Some(Request::RejectJob(rejected))
                            if self.profile.protocol_revision >= RESOURCE_PROTOCOL_REVISION =>
                        {
                            self.rejected(rejected).await?;
                        }
                        Some(Request::Heartbeat(heartbeat)) => {
                            // A decoded heartbeat (even from an idle worker) is a
                            // status sighting independent of lease maintenance.
                            if let Some(publisher) = &self.build_heartbeat {
                                let _ = publisher.send(());
                            }
                            if retry_at.is_some() {
                                continue;
                            }
                            let elapsed = self.gateway.0.clock.now() - self.registration_checked;
                            if Duration::try_from(elapsed).is_ok_and(|elapsed| elapsed >= REGISTRATION_INTERVAL)
                                && let Err(error) = self.refresh_availability().await {
                                refresh = true;
                                self.defer_or_fail(error)?;
                                continue;
                            }
                            if let Err(error) = self.heartbeat(heartbeat).await {
                                self.defer_or_fail(error)?;
                            }
                        }
                        _ => return Err(Status::invalid_argument("unexpected worker session message")),
                    }
                }
                hint = hints.recv() => match hint {
                    Ok(Hint::Job(arch)) => {
                        if self.claims.supports(&arch) {
                            self.claims.wake();
                        }
                    }
                    Ok(Hint::BadhostCleared(worker_id)) => {
                        if worker_id == self.profile.worker_id {
                            self.claims.restart_scan();
                        }
                    }
                    Ok(Hint::Exhausted(_)) => {}
                    Ok(Hint::Cancel(id)) => {
                        if self.assignments.contains_key(&id) {
                            if retry_at.is_some() {
                                resync = true;
                            } else if let Err(error) = self.check_cancel(id).await {
                                resync = true;
                                self.defer_or_fail(error)?;
                            }
                        }
                    }
                    Ok(Hint::Sysrq(hint)) => {
                        if let Some(assignment) = self.assignments.get(&hint.job.id)
                            && assignment.lease.job.attempt == hint.job.attempt
                            && assignment.phase == Phase::Running
                        {
                            send_sysrq(
                                self.outbox,
                                Sysrq {
                                    job_id: wire_id(hint.job.id),
                                    attempt: hint.job.attempt.get(),
                                    key: hint.key.as_str().to_owned(),
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(Hint::Resync) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        resync = true;
                        self.claims.wake();
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }

    fn can_claim(&self) -> bool {
        !self.drained && Instant::now() < self.claim_until
    }

    fn readiness(&self) -> Readiness<'_> {
        Readiness {
            session: self.session_id,
            generation: self.generation,
            accepting: self.accepting && self.can_claim(),
        }
    }

    async fn publish_readiness(&self, readiness: Readiness<'_>) {
        record_readiness(
            self.gateway.0.redis.as_ref(),
            &self.profile.worker_id,
            readiness,
            self.gateway.0.settings.heartbeat_ttl.as_std(),
        )
        .await;
    }

    async fn set_accepting(&mut self, accepting: bool) {
        if self.accepting != accepting {
            self.accepting = accepting;
            self.publish_readiness(self.readiness()).await;
        }
    }

    async fn ready(&mut self, ready: Ready) {
        let advertised = ready.free_slots > 0;
        if !self.can_claim() {
            self.set_accepting(false).await;
            return;
        }
        // A Ready preceding the response to an enforced assignment may have
        // been generated before the worker accounted for it. Only a withdrawal
        // is authoritative until that assignment's response arrives.
        if self.awaiting_resolution.is_some() {
            if !advertised {
                self.free = ResourceVector::default();
                self.set_accepting(false).await;
            }
            return;
        }
        self.claims.clear_ready_rejections();
        let pending = self
            .assignments
            .values()
            .filter(|assignment| assignment.sent_assign && assignment.phase.is_pending())
            .count();
        // Unacknowledged slot-only assignments have no reliable debit.
        let free = match ready.free {
            Some(free) if advertised && pending == 0 => ResourceVector {
                cpu_millis: free.cpu_millis,
                memory_bytes: free.memory_bytes,
                disk_bytes: free.disk_bytes,
            },
            _ => ResourceVector::default(),
        };
        let credit = available_credit(
            self.profile.slots,
            self.assignments.len(),
            ready.free_slots,
            pending,
        );
        let slots_opened = self.credits == 0 && credit > 0;
        if slots_opened {
            self.claims.available_since(Instant::now());
        }
        let enforce = self.gateway.0.sizing.mode(
            &self.gateway.0.settings.sizing,
            &self.profile.pool,
            self.profile.protocol_revision,
        ) == SizingMode::Enforce;
        if enforce && !lease::fits(free, self.free) {
            self.claims.restart_scan();
        }
        self.free = free;
        self.credits = credit;
        if credit == 0 {
            self.claims.pause();
        } else if !enforce || slots_opened {
            self.claims.wake();
        }
        self.set_accepting(advertised).await;
    }

    async fn refresh_availability(&mut self) -> Result<(), MaintenanceError> {
        let mut conn = self
            .gateway
            .0
            .db
            .pool()
            .acquire()
            .await
            .map_err(BuildError::from)?;
        let worker = PgWorkers
            .get(&mut conn, &self.profile.worker_id)
            .await?
            .ok_or_else(|| Status::unavailable("worker registration unavailable"))?;
        drop(conn);
        self.claims.db_succeeded();
        self.registration_checked = self.gateway.0.clock.now();
        Ok(self.availability(worker).await?)
    }

    async fn availability(&mut self, worker: Worker) -> Result<(), Status> {
        if worker.disabled_at.is_some() && !self.drained {
            self.drained = true;
            self.credits = 0;
            self.claims.pause();
            self.set_accepting(false).await;
            send(
                self.outbox,
                Response::Drain(Drain {
                    reason: worker
                        .disabled_reason
                        .unwrap_or_else(|| "worker is disabled".into()),
                }),
            )
            .await?;
        }
        // Drain is irreversible in the worker protocol. An enabled worker can
        // accept work again when it reconnects.
        Ok(())
    }

    async fn resume(
        &mut self,
        resumes: impl ExactSizeIterator<Item = Action>,
    ) -> Result<(), Status> {
        if resumes.len() == 0 {
            return Ok(());
        }
        let owned: HashSet<_> = {
            let mut conn = self
                .gateway
                .0
                .db
                .pool()
                .acquire()
                .await
                .map_err(unavailable)?;
            PgBuildJobs
                .active_leases_for_worker(&mut conn, &self.profile.worker_id)
                .await
                .map_err(unavailable)?
                .into_iter()
                .collect()
        };
        for action in resumes {
            let resume = match action {
                Action::Discard(job) => {
                    send_cancel(self.outbox, job.job_id, job.attempt, CancelMode::Discard).await?;
                    continue;
                }
                Action::Candidate(job) => job,
            };
            let Some(previous) = lease::from_wire(resume.job_id, resume.attempt, resume.lease_id)
                .filter(|lease| owned.contains(lease))
            else {
                send_cancel(
                    self.outbox,
                    resume.job_id,
                    resume.attempt,
                    CancelMode::Discard,
                )
                .await?;
                continue;
            };
            match self.hand_over(previous).await? {
                Ok(assignment) => {
                    self.send_renewed(&assignment).await?;
                    self.assignments.insert(previous.job.id, assignment);
                }
                Err(mode) => send_cancel(self.outbox, resume.job_id, resume.attempt, mode).await?,
            }
        }
        Ok(())
    }

    async fn hand_over(
        &self,
        previous: JobLease,
    ) -> Result<Result<Assignment, CancelMode>, Status> {
        if JobLane::for_worker(&self.profile) == JobLane::Yocto {
            return self.hand_over_yocto(previous).await;
        }
        let followup = pesign::for_attempt(self.gateway, previous.job)
            .await?
            .is_some();
        if followup && !pesign::capable(&self.profile) {
            return Ok(Err(CancelMode::Discard));
        }
        let mut tx = self
            .gateway
            .0
            .db
            .pool()
            .begin()
            .await
            .map_err(unavailable)?;
        let location = PgBuildJobs
            .locate(&mut tx, previous.job.id)
            .await
            .map_err(unavailable)?;
        let Some(location) = location.filter(|loc| loc.job == previous.job) else {
            return Ok(Err(CancelMode::Discard));
        };
        let inputs = PgBuildJobs
            .dispatch_inputs(&mut tx, previous.job.id)
            .await
            .map_err(unavailable)?;
        let Some(inputs) = inputs.filter(|input| {
            input.lease_id.is_some_and(|lease_id| {
                lease::matches(
                    JobLease {
                        job: input.job,
                        lease_id,
                    },
                    previous,
                )
            })
        }) else {
            return Ok(Err(CancelMode::Discard));
        };
        if let Some(mode) = location.cancel_mode {
            return Ok(Err(mode));
        }
        let Some(phase) = Phase::from_active_state(inputs.state) else {
            return Ok(Err(CancelMode::Discard));
        };
        let buildinfo = match inputs::buildinfo_for_session(&inputs.buildinfo, &self.profile) {
            Ok(buildinfo) => buildinfo,
            Err(reason) => {
                tracing::warn!(job = ?previous.job, %reason, "cannot resume package job");
                return Ok(Err(CancelMode::Discard));
            }
        };
        // Handover rotates the lease, not the executor recorded for the attempt.
        let original_grant = PgBuildJobs
            .resource_grant(&mut tx, previous.job)
            .await
            .map_err(unavailable)?;
        let original_kvm = original_grant
            .as_ref()
            .is_some_and(|grant| grant.execution_class == ExecutionClass::Kvm);
        if !followup {
            let route = matching::PackageRoute::from_info(&buildinfo, &inputs.target.arch);
            let policies = policies::load_effective_batch(
                &mut tx,
                &[(inputs.target.repository_id, &inputs.package_name)],
            )
            .await
            .map_err(unavailable)?;
            let requires_kvm = policies
                .first()
                .is_some_and(|policy| policy.isolation_policy == IsolationPolicy::Kvm)
                || (original_kvm && route.needs_native_grant());
            match route.native_boot(&inputs.target.arch, requires_kvm, &self.profile) {
                Ok(true) if original_grant.is_some() && !original_kvm => {
                    return Ok(Err(CancelMode::Discard));
                }
                Err(matching::RouteError::UnfrozenBootstrap) => {
                    let payload =
                        serde_json::to_value(RepoScanV1::new(inputs.prpa)).map_err(unavailable)?;
                    events::append(&mut tx, &recheck_event(&payload))
                        .await
                        .map_err(unavailable)?;
                    tx.commit().await.map_err(unavailable)?;
                    return Ok(Err(CancelMode::Discard));
                }
                Err(matching::RouteError::Unsupported) => return Ok(Err(CancelMode::Discard)),
                Ok(_) => {}
            }
        }
        let handed = PgBuildJobs
            .hand_over(
                &mut tx,
                previous,
                self.session_id,
                self.gateway.0.settings.lease_duration.as_std(),
            )
            .await;
        let handed = match handed {
            Ok(handed) => handed,
            Err(BuildError::Fenced) => {
                // A cancellation can race the unlocked reads above. Report it
                // only if the presented generation still owns this attempt.
                let current = PgBuildJobs
                    .dispatch_inputs(&mut tx, previous.job.id)
                    .await
                    .map_err(unavailable)?;
                let mode = if current.is_some_and(|input| {
                    input.lease_id.is_some_and(|lease_id| {
                        lease::matches(
                            JobLease {
                                job: input.job,
                                lease_id,
                            },
                            previous,
                        )
                    })
                }) {
                    PgBuildJobs
                        .locate(&mut tx, previous.job.id)
                        .await
                        .map_err(unavailable)?
                        .filter(|loc| loc.job == previous.job)
                        .and_then(|loc| loc.cancel_mode)
                        .unwrap_or(CancelMode::Discard)
                } else {
                    CancelMode::Discard
                };
                return Ok(Err(mode));
            }
            Err(error) => return Err(unavailable(error)),
        };
        let project_boot_capable =
            self.supports_project_boot() && (original_grant.is_none() || original_kvm);
        let Some(grants) = self.grants(
            handed.lease,
            handed.lease_expires_at,
            &buildinfo,
            project_boot_capable,
            followup,
        ) else {
            return Ok(Err(CancelMode::Discard));
        };
        tx.commit().await.map_err(unavailable)?;
        Ok(Ok(Assignment {
            lease: handed.lease,
            deadline: handed.lease_expires_at,
            grants,
            phase,
            sent_assign: false,
            cancel: None,
            last_seen: None,
            progress: None,
        }))
    }

    async fn hand_over_yocto(
        &self,
        previous: JobLease,
    ) -> Result<Result<Assignment, CancelMode>, Status> {
        if !self.supports_yocto() {
            return Ok(Err(CancelMode::Discard));
        }
        let mut tx = self
            .gateway
            .0
            .db
            .pool()
            .begin()
            .await
            .map_err(unavailable)?;
        let current = |job: &obsr_db::build::jobs::YoctoBuildJob| {
            job.job == previous.job && job.lease_id == Some(previous.lease_id)
        };
        let Some(job) = PgBuildJobs
            .yocto_job(&mut tx, previous.job.id)
            .await
            .map_err(unavailable)?
            .filter(current)
        else {
            return Ok(Err(CancelMode::Discard));
        };
        if let Some(mode) = job.cancel_mode {
            return Ok(Err(mode));
        }
        let (Some(phase), Some(execution)) = (
            Phase::from_active_state(job.state),
            job.task_spec.execution.as_ref(),
        ) else {
            return Ok(Err(CancelMode::Discard));
        };
        if !recipe_check::supports_yocto(
            self.profile.protocol_revision,
            !job.task_spec.check_disabled_units.is_empty(),
            |cap| self.profile.capabilities.contains(cap),
        ) {
            return Ok(Err(CancelMode::Discard));
        }
        let Some(context) = PgBuildJobs
            .retry_context(&mut tx, previous.job)
            .await
            .map_err(unavailable)?
            .filter(|context| {
                JobLane::Yocto.admit(&context.policy, &self.profile).is_ok()
                    && self.profile.build_arches.contains(&context.arch)
            })
        else {
            return Ok(Err(CancelMode::Discard));
        };
        if context.grant.execution_class != matching::execution_class(&self.profile) {
            return Ok(Err(CancelMode::Discard));
        }
        let handed = match PgBuildJobs
            .hand_over(
                &mut tx,
                previous,
                self.session_id,
                self.gateway.0.settings.lease_duration.as_std(),
            )
            .await
        {
            Ok(handed) => handed,
            Err(BuildError::Fenced) => {
                let mode = PgBuildJobs
                    .yocto_job(&mut tx, previous.job.id)
                    .await
                    .map_err(unavailable)?
                    .filter(current)
                    .and_then(|job| job.cancel_mode)
                    .unwrap_or(CancelMode::Discard);
                return Ok(Err(mode));
            }
            Err(error) => return Err(unavailable(error)),
        };
        let grants = capability::Grants::yocto(
            self.gateway,
            &self.profile.worker_id,
            handed.lease,
            handed.lease_expires_at,
            execution,
        )?;
        let units = results::job_units(&mut tx, previous.job.id)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(Ok(Assignment {
            lease: handed.lease,
            deadline: handed.lease_expires_at,
            grants,
            phase,
            sent_assign: false,
            cancel: None,
            last_seen: None,
            progress: Some(Box::new(YoctoProgress::new(
                units.into_iter().map(|member| member.unit.into()),
            ))),
        }))
    }

    fn supports_project_boot(&self) -> bool {
        self.profile.protocol_revision >= PROJECT_BOOT_PROTOCOL_REVISION
            && self.profile.execution_class == Some(ExecutionClass::Kvm)
    }

    fn supports_yocto(&self) -> bool {
        matching::supports_yocto(&self.profile)
    }

    fn grants(
        &self,
        lease: JobLease,
        deadline: OffsetDateTime,
        buildinfo: &BuildInfo,
        project_boot_capable: bool,
        followup: bool,
    ) -> Option<capability::Grants> {
        capability::Grants::new(
            self.gateway,
            &self.profile.worker_id,
            lease,
            deadline,
            buildinfo,
            project_boot_capable,
            followup,
        )
        .inspect_err(|reason| {
            tracing::error!(job_id = wire_id(lease.job.id), attempt = lease.job.attempt.get(), %reason, "invalid job buildinfo");
        })
        .ok()
    }

    async fn assign(
        &mut self,
        claim: Claim<BuildAssignment>,
        arch: &Arch,
        requires_kvm: bool,
        admission: Admission,
    ) -> Result<(), Status> {
        // Package claim queries only return this XML payload. A typed claim
        // must use its own input assembly and grants before reaching offer.
        let BuildAssignment {
            lease,
            job_name,
            mut buildinfo,
        } = claim.item;
        let deadline = claim.lease_expires_at;
        let prepared = pesign::prepare_offer(self.gateway, &self.profile, lease, &mut buildinfo)
            .await
            .and_then(|followup| {
                inputs::buildinfo_for_session(&buildinfo, &self.profile)
                    .map(|info| (followup, info))
            });
        let (followup, mut info) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                tracing::warn!(job = ?lease.job, %error, "could not prepare job offer");
                self.release(lease, Some(RejectReason::InvalidGrant))
                    .await?;
                return Ok(());
            }
        };
        let requires_bootstrap = if followup {
            false
        } else {
            match matching::PackageRoute::from_info(&info, arch).native_boot(
                arch,
                requires_kvm,
                &self.profile,
            ) {
                Ok(required) => required,
                Err(reason) => {
                    tracing::warn!(job = ?lease.job, ?reason, "cannot route package offer");
                    self.release_assignment(
                        lease,
                        Some(RejectReason::InvalidGrant),
                        reason == matching::RouteError::UnfrozenBootstrap,
                    )
                    .await?;
                    return Ok(());
                }
            }
        };
        if let Err(error) = inputs::prepare_offer(
            self.gateway,
            lease,
            &mut buildinfo,
            &mut info,
            requires_bootstrap,
            followup,
        )
        .await
        {
            tracing::warn!(job = ?lease.job, %error, "could not prepare job offer");
            self.release(lease, Some(RejectReason::InvalidGrant))
                .await?;
            return Ok(());
        }
        let Some(grants) = self.grants(
            lease,
            deadline,
            &info,
            self.supports_project_boot(),
            followup,
        ) else {
            self.release(lease, None).await?;
            return Ok(());
        };
        let capability_token = grants.issue(self.gateway)?;
        let message = AssignJob {
            job_id: wire_id(lease.job.id),
            attempt: lease.job.attempt.get(),
            lease_id: lease.lease_id.get(),
            lease_expires_at: wire_time(deadline)?,
            job_name,
            buildinfo: buildinfo.into_bytes(),
            capability_token,
            grant: admission.grant().map(wire_grant),
            yocto_task: None,
        };
        self.offer(
            message,
            Assignment {
                lease,
                deadline,
                grants,
                phase: Phase::Assigned,
                sent_assign: true,
                cancel: None,
                last_seen: None,
                progress: None,
            },
            admission,
        )
        .await
    }

    async fn assign_yocto(
        &mut self,
        claim: Claim<YoctoClaim>,
        admission: Admission,
    ) -> Result<(), Status> {
        let lease = claim.item.lease;
        let deadline = claim.lease_expires_at;
        let view = {
            let mut conn = self
                .gateway
                .0
                .db
                .pool()
                .acquire()
                .await
                .map_err(unavailable)?;
            PgBuildJobs.yocto_assignment(&mut conn, lease).await
        };
        let prepared = match view {
            Ok(Some(view)) => (|| {
                let execution = view.task_spec.execution.as_ref()?;
                let grants = capability::Grants::yocto(
                    self.gateway,
                    &self.profile.worker_id,
                    lease,
                    deadline,
                    execution,
                )
                .ok()?;
                let task = yocto::assemble(view, &self.profile).ok()?;
                let token = grants.issue(self.gateway).ok()?;
                Some((task, grants, token))
            })(),
            Ok(None) => return Ok(()),
            Err(BuildError::InvalidInput) => None,
            Err(error) => return Err(unavailable(error)),
        };
        let Some((task, grants, capability_token)) = prepared else {
            tracing::warn!(job = ?lease.job, "invalid Yocto assignment data");
            self.release(lease, Some(RejectReason::InvalidGrant))
                .await?;
            return Ok(());
        };
        let message = AssignJob {
            job_id: wire_id(lease.job.id),
            attempt: lease.job.attempt.get(),
            lease_id: lease.lease_id.get(),
            lease_expires_at: wire_time(deadline)?,
            job_name: claim.item.job_name,
            capability_token,
            grant: admission.grant().map(wire_grant),
            yocto_task: Some(task),
            buildinfo: Vec::new(),
        };
        if let Err(error) = check_assign(&message) {
            tracing::warn!(
                job = ?lease.job,
                encoded = error.encoded,
                limit = error.limit,
                "oversized Yocto assignment"
            );
            self.release(lease, Some(RejectReason::InvalidGrant))
                .await?;
            return Ok(());
        }
        let progress = message
            .yocto_task
            .as_ref()
            .map(|task| Box::new(YoctoProgress::new(task.units.iter().cloned())));
        self.offer(
            message,
            Assignment {
                lease,
                deadline,
                grants,
                phase: Phase::Assigned,
                sent_assign: true,
                cancel: None,
                last_seen: None,
                progress,
            },
            admission,
        )
        .await
    }

    async fn offer(
        &mut self,
        message: AssignJob,
        assignment: Assignment,
        admission: Admission,
    ) -> Result<(), Status> {
        let lease = assignment.lease;
        self.assignments.insert(lease.job.id, assignment);
        self.free = admission
            .grant()
            .map_or_else(ResourceVector::default, |grant| {
                lease::resource_credit(self.free, grant.charged)
            });
        if admission.required().is_some() {
            self.awaiting_resolution = Some(lease.job.id);
            self.credits = 0;
            self.claims.pause();
        } else {
            self.credits = credit_after_assignment(self.credits);
        }
        send(self.outbox, Response::AssignJob(message)).await
    }

    fn progress(&mut self, report: JobProgress) {
        if self.stop.is_cancelled() {
            return;
        }
        let Some(id) = report_id(report.job_id) else {
            return;
        };
        let Some(assignment) = self.assignments.get_mut(&id) else {
            return;
        };
        // Only the separate publisher touches Redis. Progress never changes
        // lease deadlines, heartbeat freshness, the database or the outbox.
        let now = self.gateway.0.clock.now();
        if let Some(progress) = &mut assignment.progress
            && assignment.phase == Phase::Running
            && assignment.cancel.is_none()
            && now < assignment.deadline
            && let Some(sample) = progress.record(assignment.lease, report)
        {
            metrics::counter!("obsr_dispatcher_yocto_progress_total").increment(1);
            if let Some(publisher) = &self.gateway.0.yocto_progress {
                let publication = progress
                    .publication
                    .get_or_insert_with(|| publisher.publication(assignment.lease, self.stop));
                publication.offer(sample, now, assignment.deadline);
            }
        }
    }

    fn resolved(&mut self, id: JobId) {
        if self.awaiting_resolution == Some(id) {
            self.awaiting_resolution = None;
        }
    }

    async fn started(&mut self, message: JobStarted) -> Result<(), Status> {
        let Some(id) = report_id(message.job_id) else {
            return Ok(());
        };
        let Some(assignment) = self.assignments.get_mut(&id).filter(|assignment| {
            assignment.lease.job.attempt.get() == message.attempt
                && message.slot < self.profile.slots
        }) else {
            return Ok(());
        };
        let Some(phase) = assignment.phase.step(Event::Start) else {
            return Ok(());
        };
        let mut tx = self
            .gateway
            .0
            .db
            .pool()
            .begin()
            .await
            .map_err(unavailable)?;
        match PgBuildJobs.mark_started(&mut tx, assignment.lease).await {
            Ok(()) => tx.commit().await.map_err(unavailable)?,
            Err(BuildError::Fenced | BuildError::InvalidTransition) => {
                drop(tx);
                let mode = assignment.request_cancel(CancelMode::Discard);
                if let Some(mode) = mode {
                    send_cancel(self.outbox, message.job_id, message.attempt, mode).await?;
                }
            }
            Err(error) => return Err(unavailable(error)),
        }
        assignment.phase = phase;
        self.resolved(id);
        Ok(())
    }

    async fn finished(&mut self, message: JobFinished) -> Result<(), Status> {
        let Some(id) = report_id(message.job_id) else {
            return Ok(());
        };
        let Some(assignment) = self
            .assignments
            .get(&id)
            .filter(|assignment| assignment.lease.job.attempt.get() == message.attempt)
        else {
            return Ok(());
        };
        let lease = assignment.lease;
        self.assignments.remove(&id);
        let released = message.committed || self.release(lease, None).await?;
        self.resolved(id);
        if !released {
            // A newer generation may still be serving logs for this attempt.
            return Ok(());
        }
        if !message.committed {
            tracing::warn!(
                job_id = message.job_id,
                attempt = message.attempt,
                lease_id = lease.lease_id.get(),
                worker_id = %self.profile.worker_id,
                outcome = message.outcome().as_str_name(),
                "released job lease without a committed result"
            );
        }
        logs::finish(self.gateway, lease.job).await;
        Ok(())
    }

    async fn rejected(&mut self, message: RejectJob) -> Result<(), Status> {
        let Some(lease) = lease::from_wire(message.job_id, message.attempt, message.lease_id)
        else {
            return Ok(());
        };
        let id = lease.job.id;
        if !self.assignments.get(&id).is_some_and(|assignment| {
            assignment.phase.is_pending() && lease::matches(assignment.lease, lease)
        }) {
            return Ok(());
        }
        self.assignments.remove(&id);
        let reason = RejectReason::try_from(message.reason).unwrap_or(RejectReason::Unspecified);
        let released = self.release(lease, Some(reason)).await?;
        self.resolved(id);
        if released {
            let label = match reason {
                RejectReason::InsufficientResources => "insufficient_resources",
                RejectReason::ExceedsCapacity => "exceeds_capacity",
                RejectReason::InvalidGrant => "invalid_grant",
                RejectReason::Unspecified => "unknown",
            };
            metrics::counter!("obsr_dispatcher_rejected_jobs_total", "reason" => label)
                .increment(1);
            logs::finish(self.gateway, lease.job).await;
        }
        Ok(())
    }

    async fn release(
        &mut self,
        lease: JobLease,
        rejection: Option<RejectReason>,
    ) -> Result<bool, Status> {
        self.release_assignment(lease, rejection, false).await
    }

    async fn release_assignment(
        &mut self,
        lease: JobLease,
        rejection: Option<RejectReason>,
        recheck: bool,
    ) -> Result<bool, Status> {
        let mut tx = self
            .gateway
            .0
            .db
            .pool()
            .begin()
            .await
            .map_err(unavailable)?;
        match PgBuildJobs.release(&mut tx, lease).await {
            Ok(()) => {}
            Err(BuildError::Fenced) => return Ok(false),
            Err(error) => return Err(unavailable(error)),
        }
        if recheck
            && let Some(inputs) = PgBuildJobs
                .dispatch_inputs(&mut tx, lease.job.id)
                .await
                .map_err(unavailable)?
            && inputs.state == BuildJobState::Scheduled
        {
            let payload =
                serde_json::to_value(RepoScanV1::new(inputs.prpa)).map_err(unavailable)?;
            events::append(&mut tx, &recheck_event(&payload))
                .await
                .map_err(unavailable)?;
        }
        let mut released_hold = None;
        if let Some(reason) = rejection {
            if let Some(hold) = reservations::active_for_worker(&mut tx, &self.profile.worker_id)
                .await
                .map_err(unavailable)?
                .filter(|hold| hold.job_id == lease.job.id)
                && reservations::release(&mut tx, &hold)
                    .await
                    .map_err(unavailable)?
            {
                released_hold = Some(hold);
            }
            // The lane may be scanning concurrently. Block this ID before the
            // transaction makes it visible as scheduled again.
            self.claims
                .reject(lease.job.id, reason == RejectReason::InsufficientResources);
        }
        tx.commit().await.map_err(unavailable)?;
        if let Some(hold) = released_hold {
            crate::reservations::record(&hold.pool, "released");
        }
        Ok(true)
    }

    async fn heartbeat(&mut self, heartbeat: Heartbeat) -> Result<(), MaintenanceError> {
        let now = self.gateway.0.clock.now();
        let mut reported = HashSet::new();
        for slot in heartbeat.slots {
            if slot.state != i32::from(SlotState::Busy) || slot.slot >= self.profile.slots {
                continue;
            }
            let Some(id) = report_id(slot.job_id) else {
                continue;
            };
            let Some(assignment) = self
                .assignments
                .get(&id)
                .filter(|assignment| assignment.lease.job.attempt.get() == slot.attempt)
            else {
                continue;
            };
            if !reported.insert(id) {
                continue;
            }
            let remaining = (assignment.deadline - now).try_into().unwrap_or_default();
            let lease = assignment.lease;
            let duration = self.gateway.0.settings.lease_duration.as_std();
            let live = if assignment.cancel.is_none() && lease::renew_due(remaining, duration) {
                self.renew(lease, duration).await?
            } else {
                self.check_cancel(id).await?
            };
            if live && let Some(assignment) = self.assignments.get_mut(&id) {
                assignment.last_seen = Some(now.unix_timestamp());
            }
        }
        let seen: Vec<_> = self
            .assignments
            .values()
            .filter_map(|assignment| assignment.last_seen.map(|seen| (assignment.lease, seen)))
            .collect();
        let readiness = self.readiness();
        self.gateway
            .0
            .live
            .record(&self.profile.worker_id, readiness, &seen)
            .await;
        // Refresh the hint after the heartbeat so it covers the heartbeat TTL.
        self.publish_readiness(readiness).await;
        Ok(())
    }

    async fn renew(
        &mut self,
        lease: JobLease,
        duration: Duration,
    ) -> Result<bool, MaintenanceError> {
        let mut tx = self
            .gateway
            .0
            .db
            .pool()
            .begin()
            .await
            .map_err(BuildError::from)?;
        let renewal = match PgBuildJobs.renew(&mut tx, lease, duration).await {
            Ok(renewal) => renewal,
            Err(BuildError::Fenced) => {
                drop(tx);
                self.check_cancel(lease.job.id).await?;
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        tx.commit().await.map_err(BuildError::from)?;
        self.claims.db_succeeded();
        let assignment = self
            .assignments
            .get_mut(&lease.job.id)
            .expect("renewal belongs to a locally active assignment");
        assignment.deadline = renewal.lease_expires_at;
        if let Some(cancel) = renewal.cancel {
            self.notify_cancel(lease.job, cancel).await?;
            Ok(false)
        } else {
            assignment
                .grants
                .renew(self.gateway.0.clock.now(), assignment.deadline)?;
            let assignment = &self.assignments[&lease.job.id];
            self.send_renewed(assignment).await?;
            Ok(true)
        }
    }

    async fn send_renewed(&self, assignment: &Assignment) -> Result<(), Status> {
        let lease = assignment.lease;
        let deadline = assignment.deadline;
        let capability_token = assignment.grants.issue(self.gateway)?;
        send(
            self.outbox,
            Response::LeaseRenewed(LeaseRenewed {
                job_id: wire_id(lease.job.id),
                attempt: lease.job.attempt.get(),
                lease_id: lease.lease_id.get(),
                lease_expires_at: wire_time(deadline)?,
                capability_token,
            }),
        )
        .await
    }

    async fn notify_cancel(&mut self, job: JobAttempt, cancel: CancelMode) -> Result<(), Status> {
        let assignment = self
            .assignments
            .get_mut(&job.id)
            .expect("cancellation belongs to a locally active assignment");
        if let Some(mode) = assignment.request_cancel(cancel) {
            send_cancel(self.outbox, wire_id(job.id), job.attempt.get(), mode).await?;
        }
        Ok(())
    }

    async fn resync(&mut self) -> Result<(), MaintenanceError> {
        let ids: Vec<_> = self.assignments.keys().copied().collect();
        for id in ids {
            self.check_cancel(id).await?;
        }
        Ok(())
    }

    async fn check_cancel(&mut self, id: JobId) -> Result<bool, MaintenanceError> {
        let Some(assignment) = self.assignments.get(&id) else {
            return Ok(false);
        };
        let job = assignment.lease.job;
        let mut conn = self
            .gateway
            .0
            .db
            .pool()
            .acquire()
            .await
            .map_err(BuildError::from)?;
        let location = if assignment.progress.is_some() {
            PgBuildJobs
                .yocto_job(&mut conn, id)
                .await?
                .filter(|location| {
                    location.job == job && location.lease_id == Some(assignment.lease.lease_id)
                })
                .map(|location| (location.state, location.cancel_mode))
        } else {
            PgBuildJobs
                .locate(&mut conn, id)
                .await?
                .filter(|location| location.job == job)
                .map(|location| (location.state, location.cancel_mode))
        };
        drop(conn);
        self.claims.db_succeeded();
        let Some((state, cancel)) = location else {
            return Ok(false);
        };
        if let Some(mode) = cancel {
            self.notify_cancel(job, mode).await?;
            return Ok(false);
        }
        Ok(assignment.cancel.is_none()
            && matches!(state, BuildJobState::Dispatched | BuildJobState::Building))
    }
}

// Ready(0) or the cutoff can revoke credit while the claim commits.
fn credit_after_assignment(credits: u32) -> u32 {
    lease::credit(credits, 1)
}

fn available_credit(slots: u32, active: usize, reported: u32, pending: usize) -> u32 {
    let active = u32::try_from(active).unwrap_or(u32::MAX);
    let pending = u32::try_from(pending).unwrap_or(u32::MAX);
    lease::credit(reported, pending).min(slots.saturating_sub(active))
}

fn report_id(id: u64) -> Option<JobId> {
    i64::try_from(id).ok().filter(|id| *id > 0).map(JobId::new)
}

fn wire_id(id: JobId) -> u64 {
    id.get().cast_unsigned()
}

fn recheck_event(payload: &serde_json::Value) -> NewEvent<'_> {
    NewEvent {
        kind: RepoScanV1::TYPE,
        version: RepoScanV1::VERSION as i16,
        payload,
    }
}

fn wire_time(time: OffsetDateTime) -> Result<u64, Status> {
    u64::try_from(time.unix_timestamp()).map_err(unavailable)
}

fn wire_grant(grant: ResourceGrant) -> wire::ResourceGrant {
    wire::ResourceGrant {
        jobs: grant.jobs,
        cpu_limit_millis: grant.cpu_limit_millis,
        charged: Some(wire::ResourceVector {
            cpu_millis: grant.charged.cpu_millis,
            memory_bytes: grant.charged.memory_bytes,
            disk_bytes: grant.charged.disk_bytes,
        }),
    }
}

async fn send(outbox: &Outbox, message: Response) -> Result<(), Status> {
    outbox
        .send(Ok(SessionResponse {
            message: Some(message),
        }))
        .await
        .map_err(|_| Status::unavailable("worker is disconnected"))
}

async fn send_sysrq(outbox: &Outbox, command: Sysrq) -> Result<(), Status> {
    let (job_id, attempt) = (command.job_id, command.attempt);
    send(outbox, Response::Sysrq(command)).await?;
    tracing::info!(
        event = "sysrq_dispatch",
        stage = "queued_to_worker_stream",
        job_id,
        attempt,
        "SysRq queued to the local Worker stream outbox"
    );
    Ok(())
}

async fn send_cancel(
    outbox: &Outbox,
    job_id: u64,
    attempt: u32,
    mode: CancelMode,
) -> Result<(), Status> {
    send(
        outbox,
        Response::CancelJob(CancelJob {
            job_id,
            attempt,
            mode: lease::wire_cancel(mode).into(),
        }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use tracing::Subscriber;
    use tracing_subscriber::layer::{Context as LayerContext, Layer, SubscriberExt};

    use super::*;

    #[test]
    fn sysrq_dispatch_is_logged_only_after_successful_outbox_send() {
        struct CountEvents(Arc<AtomicUsize>);

        impl<S: Subscriber> Layer<S> for CountEvents {
            fn on_event(&self, event: &tracing::Event<'_>, _: LayerContext<'_, S>) {
                if event.fields().any(|field| field.name() == "event") {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountEvents(Arc::clone(&count)));
        tracing::subscriber::with_default(subscriber, || {
            let (outbox, mut receiver) = mpsc::channel(1);
            outbox.try_send(Ok(SessionResponse::default())).unwrap();
            let command = Sysrq {
                job_id: 42,
                attempt: 3,
                key: "t".into(),
            };
            let mut ctx = Context::from_waker(Waker::noop());
            let mut sending = std::pin::pin!(send_sysrq(&outbox, command.clone()));

            assert!(sending.as_mut().poll(&mut ctx).is_pending());
            assert_eq!(count.load(Ordering::Relaxed), 0);

            receiver.try_recv().unwrap().unwrap();
            assert!(matches!(
                sending.as_mut().poll(&mut ctx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(
                receiver.try_recv().unwrap().unwrap().message,
                Some(Response::Sysrq(command.clone()))
            );
            assert_eq!(count.load(Ordering::Relaxed), 1);

            drop(receiver);
            let mut sending = std::pin::pin!(send_sysrq(&outbox, command));
            let Poll::Ready(Err(status)) = sending.as_mut().poll(&mut ctx) else {
                panic!("sending to a disconnected worker must fail");
            };
            assert_eq!(status.code(), tonic::Code::Unavailable);
            assert_eq!(count.load(Ordering::Relaxed), 1);
        });
    }

    #[test]
    fn yocto_protocol_progress_only_keeps_new_samples_for_assigned_units_and_lease() {
        let lease = lease::from_wire(1, 2, 3).unwrap();
        let mut progress = YoctoProgress::new(["root".to_owned(), "dependency".to_owned()]);
        let first = JobProgress {
            job_id: 1,
            attempt: 2,
            lease_id: 3,
            unit: "root".into(),
            sequence: 4,
            completed: 1,
            total: 2,
            sstate_hits: Some(2),
            sstate_queries: Some(4),
        };
        assert_eq!(
            progress
                .record(lease, first.clone())
                .unwrap()
                .sstate
                .unwrap()
                .hits,
            2
        );
        let newer = JobProgress {
            sequence: 7,
            ..first.clone()
        };
        for invalid in [
            JobProgress {
                job_id: 2,
                ..newer.clone()
            },
            JobProgress {
                attempt: 3,
                ..newer.clone()
            },
            JobProgress {
                lease_id: 4,
                ..newer.clone()
            },
            JobProgress {
                unit: "ROOT".into(),
                ..newer.clone()
            },
            JobProgress {
                completed: 3,
                ..newer.clone()
            },
            JobProgress {
                unit: "dependency".into(),
                ..first.clone()
            },
        ] {
            assert!(progress.record(lease, invalid).is_none());
        }
        let second = JobProgress {
            unit: "dependency".into(),
            ..newer.clone()
        };
        assert_eq!(progress.record(lease, second).unwrap().unit, "dependency");
        for (index, (sstate_hits, sstate_queries)) in [
            (None, None),
            (Some(2), None),
            (None, Some(4)),
            (Some(7), Some(6)),
            (Some(1), Some(5)),
            (Some(2), Some(3)),
        ]
        .into_iter()
        .enumerate()
        {
            let sample = progress
                .record(
                    lease,
                    JobProgress {
                        sequence: 8 + index as u64,
                        sstate_hits,
                        sstate_queries,
                        ..newer.clone()
                    },
                )
                .unwrap();
            assert!(sample.sstate.is_none());
        }
        assert_eq!(progress.sstate.unwrap().queries, 4);
        let sample = progress
            .record(
                lease,
                JobProgress {
                    sequence: 14,
                    sstate_hits: Some(4),
                    sstate_queries: Some(7),
                    ..newer
                },
            )
            .unwrap();
        assert_eq!(sample.sstate.unwrap().hits, 4);
    }

    #[test]
    fn late_assignment_cannot_underflow_revoked_credit() {
        assert_eq!(credit_after_assignment(0), 0);
        assert_eq!(credit_after_assignment(2), 1);
    }

    #[test]
    fn ready_accounts_for_unacknowledged_assigns_without_double_counting() {
        // A three-slot worker queued Ready before seeing the first AssignJob.
        assert_eq!(available_credit(3, 1, 3, 1), 2);
        // It now acknowledges that assignment and advertises the two free slots.
        assert_eq!(available_credit(3, 1, 2, 0), 2);
        // Resumed work already occupies a slot without any pending AssignJob.
        assert_eq!(available_credit(3, 2, 9, 0), 1);
        assert_eq!(available_credit(3, 2, 1, 2), 0);
    }

    #[test]
    fn jitter_stays_inside_the_connection_age_window() {
        let duration = Duration::from_secs(100);
        for random in 0..=u8::MAX {
            let age = jitter(duration, random);
            assert!((Duration::from_secs(90)..=Duration::from_secs(110)).contains(&age));
        }
    }

    #[test]
    fn credential_expiry_caps_lifetime_and_leaves_a_heartbeat_for_reconnecting() {
        let start = Instant::now();
        let (expires, claim_until) = deadlines(
            start,
            Duration::from_secs(100),
            Duration::from_secs(30),
            Duration::from_secs(15),
            u8::MAX,
        );
        assert_eq!(expires - start, Duration::from_secs(30));
        assert_eq!(expires - claim_until, Duration::from_secs(15));

        let (_, claim_until) = deadlines(
            start,
            Duration::from_secs(100),
            Duration::from_secs(10),
            Duration::from_secs(15),
            0,
        );
        assert_eq!(claim_until, start, "a near-expiry credential cannot claim");
    }
}
