//! Worker session ownership and capacity (W1, W2, W6, W9, W10).
//!
//! The slot runner owns result handling (W3–W5, W7, W8). A disconnect suspends
//! lease-bound RPCs, not the build. An unreported terminal event retains its
//! slot and resume tuple until the supervisor can send the terminal report.

use std::collections::hash_map::RandomState;
use std::future;
use std::hash::BuildHasher;
use std::mem;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use obsr_proto::worker::v1::{
    AssignJob, CancelJob, CancelMode, Heartbeat, Hello, JobFinished, JobOutcome, JobStarted,
    LeaseRenewed, Ready, RejectJob, RejectReason, ResourceVector, ResumeJob, SessionRequest,
    SessionResponse, SlotState, SlotStatus, Welcome,
};
use obsr_proto::worker::v1::{
    session_request::Message as Outgoing, session_response::Message as Incoming,
};
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, capability::CapabilityToken,
};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tonic::Streaming;

use crate::config::NativeBootPolicy;
use crate::executor::pesign;
use crate::gateway::Gateway;
use crate::resources::{self, Execution, Resources};
use crate::rollout::Route;
use crate::{Runtime, slot};

const RETRY_MIN: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_REPORT_GRACE: Duration = Duration::from_secs(1);
const MINIMUM_VERSION_LOG_LIMIT: usize = 80;
const UNSCHEDULABLE_COOLDOWN: Duration = Duration::from_secs(5 * 60);

/// Supervises one worker identity across sessions until instructed to exit.
///
/// # Errors
///
/// Returns an error if the SIGTERM listener cannot be installed, the gateway
/// version is incompatible, or Kubernetes session state cannot be recovered or saved.
pub(crate) async fn run(runtime: Arc<Runtime>, hello: Hello) -> Result<()> {
    let mut terminate = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut supervisor = Supervisor::new(runtime, hello.slots);
    supervisor.recover().await?;
    let mut delay = Duration::ZERO;
    loop {
        let session = match supervisor
            .connect(&hello, jitter(delay), &mut terminate)
            .await
        {
            None => return supervisor.shutdown_result(),
            Some(Err(HandshakeError::Upgrade(version))) => {
                supervisor.upgrade(&version);
                None
            }
            Some(Ok(mut connection)) => {
                ensure!(
                    !supervisor.slots.deferred_start
                        || connection.revision >= RESOURCE_PROTOCOL_REVISION,
                    "Kubernetes workers require worker protocol revision {RESOURCE_PROTOCOL_REVISION}"
                );
                let connected_at = Instant::now();
                let result = supervisor.serve(&mut connection, &mut terminate).await;
                if supervisor.mode == Mode::Preserving {
                    return supervisor.shutdown_result();
                }
                if result
                    .as_ref()
                    .is_err_and(|error| error.is::<PersistenceError>())
                {
                    return result;
                }
                let uptime = connected_at.elapsed();
                let Connection {
                    outbox,
                    mut stream,
                    mut reports,
                    heartbeat,
                    ..
                } = connection;
                drop(outbox);
                let mut released = false;
                while let Ok(report) = reports.try_recv() {
                    released |= supervisor.slots.reported(
                        report,
                        supervisor
                            .runtime
                            .kube
                            .is_some()
                            .then_some(supervisor.runtime.as_ref()),
                    )?;
                }
                if released {
                    supervisor
                        .slots
                        .update_metrics(&supervisor.runtime.resources);
                }
                supervisor.disconnected();
                match result {
                    Ok(()) => {
                        // Give the peer time to consume the last reports and
                        // the end of our request stream.
                        let _ = time::timeout(CLOSE_TIMEOUT, async {
                            while let Ok(Some(_)) = stream.message().await {}
                        })
                        .await;
                        return supervisor.shutdown_result();
                    }
                    Err(error) => tracing::debug!(%error, "worker session disconnected"),
                }
                Some((uptime, heartbeat))
            }
            Some(Err(HandshakeError::Retry(error))) => {
                tracing::warn!(error = %format_args!("{error:#}"), "worker session handshake failed");
                None
            }
        };
        delay = next_reconnect_delay(delay, session);
    }
}

fn next_reconnect_delay(delay: Duration, session: Option<(Duration, Duration)>) -> Duration {
    // A peer that drops right after Welcome should not reset the backoff.
    if session.is_some_and(|(uptime, heartbeat)| uptime >= heartbeat) {
        RETRY_MIN
    } else {
        (delay * 2).clamp(RETRY_MIN, RETRY_MAX)
    }
}

fn jitter(delay: Duration) -> Duration {
    if delay.is_zero() {
        return delay;
    }
    let millis = delay.as_millis() as u64;
    let half = millis / 2;
    Duration::from_millis(millis - RandomState::new().hash_one(millis) % (half + 1))
}

type Outbox = mpsc::Sender<Frame>;

#[derive(Clone, Copy)]
struct SessionSink<'a> {
    outbox: &'a Outbox,
    revision: u32,
    advertised_pesign: bool,
    persistence: Option<&'a Runtime>,
}

impl SessionSink<'_> {
    fn sends_resources(self) -> bool {
        self.revision >= RESOURCE_PROTOCOL_REVISION
    }

    fn admits_pesign(self) -> bool {
        self.sends_resources() && self.advertised_pesign
    }

    fn native_quarantined(self) -> bool {
        self.persistence
            .and_then(|runtime| runtime.kube.as_ref())
            .is_some_and(crate::kube::Controller::native_quarantined)
    }
}

struct Frame {
    body: SessionRequest,
    receipt: Option<Receipt>,
}

#[derive(Clone, Copy)]
struct Receipt {
    job_id: u64,
    attempt: u32,
    rejected_lease: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
#[error("saving Kubernetes session state for slot {index}")]
struct PersistenceError {
    index: u32,
    #[source]
    source: anyhow::Error,
}

impl Frame {
    fn send(self, outbox: &Outbox) -> Result<()> {
        // The error owns the unsent message; don't attach its payload.
        outbox
            .try_send(self)
            .map_err(|_| anyhow!("worker session outbound stream is blocked or closed"))
    }
}

#[derive(Debug, thiserror::Error)]
enum HandshakeError {
    #[error(transparent)]
    Retry(#[from] anyhow::Error),
    #[error("worker upgrade required")]
    Upgrade(String),
}

struct Connection {
    outbox: Outbox,
    reports: mpsc::UnboundedReceiver<Receipt>,
    stream: Streaming<SessionResponse>,
    heartbeat: Duration,
    token_expires: Instant,
    revision: u32,
    advertised_pesign: bool,
}

async fn open(
    gateway: &Gateway,
    hello: Hello,
    native_boot_policy: Option<NativeBootPolicy>,
) -> Result<Connection, HandshakeError> {
    let revision = hello.protocol_revision;
    let advertised_pesign = hello
        .capabilities
        .iter()
        .any(|label| label == pesign::CAPABILITY);
    let (mut client, token_expires) = gateway
        .session_client()
        .await
        .context("worker session authentication unavailable")?;
    // Leave room for simultaneous reports from every slot without letting a
    // stalled controller accumulate an unbounded number of control messages.
    let (outbox, receive) = mpsc::channel(3 * hello.slots as usize + 16);
    send(&outbox, Outgoing::Hello(hello))?;
    let (reported, reports) = mpsc::unbounded_channel();
    // Terminal reports have no gateway acknowledgment. Treat them as sent
    // only once the transport polls them, not while they merely sit in the queue.
    let requests = ReceiverStream::new(receive).map(move |frame| {
        if let Some(receipt) = frame.receipt {
            let _ = reported.send(receipt);
        }
        frame.body
    });
    let mut stream = client
        .session(requests)
        .await
        .map_err(|status| anyhow!("opening worker session: {:?}", status.code()))?
        .into_inner();
    while let Some(message) = receive_message(&mut stream).await? {
        match message {
            Incoming::Welcome(welcome) => {
                validate_welcome(&welcome, revision, native_boot_policy)?;
                return Ok(Connection {
                    outbox,
                    reports,
                    stream,
                    heartbeat: Duration::from_secs(u64::from(welcome.heartbeat_interval)),
                    token_expires,
                    revision: welcome.protocol_revision,
                    advertised_pesign,
                });
            }
            Incoming::UpgradeRequired(required) => {
                return Err(HandshakeError::Upgrade(required.minimum_worker_version));
            }
            _ => tracing::debug!("ignoring control message before Welcome"),
        }
    }
    Err(anyhow!("worker session closed before Welcome").into())
}

fn validate_welcome(
    welcome: &Welcome,
    advertised_revision: u32,
    native_boot_policy: Option<NativeBootPolicy>,
) -> Result<()> {
    ensure!(
        !welcome.session_id.is_empty()
            && (1..=advertised_revision).contains(&welcome.protocol_revision)
            && welcome.heartbeat_interval != 0,
        "invalid worker session Welcome"
    );
    // Never resume a ProjectBoot result on a link that cannot represent it.
    // Retry as for a disconnect so leases and shutdown deadlines still advance.
    ensure!(
        native_boot_policy != Some(NativeBootPolicy::ProjectFirst)
            || welcome.protocol_revision >= PROJECT_BOOT_PROTOCOL_REVISION,
        "native KVM project-first requires worker protocol revision {PROJECT_BOOT_PROTOCOL_REVISION}"
    );
    Ok(())
}

async fn receive_message(stream: &mut Streaming<SessionResponse>) -> Result<Option<Incoming>> {
    loop {
        match stream.message().await {
            Ok(Some(SessionResponse {
                message: Some(message),
            })) => return Ok(Some(message)),
            Ok(Some(_)) => tracing::debug!("ignoring unknown worker session message"),
            Ok(None) => return Ok(None),
            Err(status) => bail!("worker session stream: {:?}", status.code()),
        }
    }
}

fn request(message: Outgoing) -> SessionRequest {
    SessionRequest {
        message: Some(message),
    }
}

fn send(outbox: &Outbox, message: Outgoing) -> Result<()> {
    Frame {
        body: request(message),
        receipt: None,
    }
    .send(outbox)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Accepting,
    Draining,
    Grace(Instant),
    Reporting(Instant),
    Discarding,
    Preserving,
}

struct Supervisor {
    runtime: Arc<Runtime>,
    slots: Slots,
    events_tx: mpsc::UnboundedSender<slot::Event>,
    events: mpsc::UnboundedReceiver<slot::Event>,
    mode: Mode,
    upgrading: bool,
    signalled: bool,
}

impl Supervisor {
    fn new(runtime: Arc<Runtime>, slots: u32) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let mut slots = Slots::new(slots);
        slots.deferred_start = runtime.kube.is_some();
        slots.update_metrics(&runtime.resources);
        Self {
            runtime,
            slots,
            events_tx,
            events,
            mode: Mode::Accepting,
            upgrading: false,
            signalled: false,
        }
    }

    async fn recover(&mut self) -> Result<()> {
        let Some(controller) = &self.runtime.kube else {
            return Ok(());
        };
        for (index, assign, started) in controller.recover().await? {
            let charge = assign
                .grant
                .as_ref()
                .ok_or(RejectReason::InvalidGrant)
                .and_then(|grant| self.runtime.resources.charge(grant, Execution::Legacy))
                .map_err(|reason| anyhow!("invalid recovered grant: {}", reason.as_str_name()))?;
            let start = if started {
                Start::Scheduled
            } else {
                Start::Pending
            };
            self.slots.recover(index, assign, charge, start, |assign| {
                slot::recover(self.runtime.clone(), index, assign, self.events_tx.clone())
            })?;
        }
        self.slots.update_metrics(&self.runtime.resources);
        Ok(())
    }

    async fn connect(
        &mut self,
        hello: &Hello,
        delay: Duration,
        terminate: &mut Signal,
    ) -> Option<Result<Connection, HandshakeError>> {
        let gateway = self.runtime.gateway.clone();
        let native_boot_policy = self.runtime.config.native_boot_policy();
        let mut hello = hello.clone();
        hello.resume = self.slots.resume();
        match self.runtime.resources.native_active() {
            Ok(true) => hello
                .capabilities
                .push(crate::executor::native::CAPABILITY.to_owned()),
            Ok(false) => {}
            Err(error) => tracing::error!(%error, "cannot advertise native rollout capability"),
        }
        let connecting = async {
            if !delay.is_zero() {
                time::sleep(delay).await;
                metrics::counter!("obsr_worker_reconnects_total").increment(1);
            }
            time::timeout(HANDSHAKE_TIMEOUT, open(&gateway, hello, native_boot_policy))
                .await
                .context("waiting for worker session handshake")?
        };
        tokio::pin!(connecting);
        loop {
            self.advance_shutdown();
            self.slots.expire(None, Instant::now());
            if self.exit() {
                return None;
            }
            let deadline = self
                .slots
                .deadlines(None)
                .chain(self.shutdown_deadline())
                .min();
            tokio::select! {
                biased;
                _ = until(deadline) => {},
                result = &mut connecting => return Some(result),
                Some(event) = self.events.recv() => { self.event(event); }
                _ = terminate.recv() => self.terminate(),
            }
        }
    }

    async fn serve(&mut self, connection: &mut Connection, terminate: &mut Signal) -> Result<()> {
        let Connection {
            outbox,
            stream,
            reports,
            heartbeat,
            token_expires,
            revision,
            advertised_pesign,
        } = connection;
        let runtime = self.runtime.clone();
        let sink = SessionSink {
            outbox,
            revision: *revision,
            advertised_pesign: *advertised_pesign,
            persistence: runtime.kube.is_some().then_some(runtime.as_ref()),
        };
        let (heartbeat, token_expires) = (*heartbeat, *token_expires);
        let now = Instant::now();
        if now >= token_expires {
            bail!("worker session access token expired");
        }
        let resume_deadline = now + heartbeat * 2;
        let mut ticks = time::interval_at(now + heartbeat, heartbeat);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut advertise = true;
        loop {
            self.advance_shutdown();
            if self.mode == Mode::Preserving {
                return Ok(());
            }
            let now = Instant::now();
            self.slots.expire(Some(resume_deadline), now);
            advertise |= self.slots.clear_elapsed_cooldown(now);
            advertise |= self.slots.report_starts(sink.outbox)?;
            self.slots.report(sink.outbox)?;
            if self.slots.retire_rejected(sink.persistence)? {
                self.slots.update_metrics(&self.runtime.resources);
                advertise = true;
            }
            if advertise
                && self
                    .slots
                    .advertise(sink, &self.runtime.resources, self.mode)?
            {
                advertise = false;
                self.runtime.ready.send_replace(
                    self.mode == Mode::Accepting
                        && !sink.native_quarantined()
                        && !self.slots.paused
                        && !runtime.resources.stopped(),
                );
            }
            if self.exit() {
                return Ok(());
            }
            let deadline = self
                .slots
                .deadlines(Some(resume_deadline))
                .chain(self.shutdown_deadline())
                .chain(self.slots.cooldown_until)
                .chain([token_expires])
                .min();
            if Instant::now() >= token_expires {
                bail!("worker session access token expired");
            }
            tokio::select! {
                biased;
                _ = until(deadline) => {}
                _ = terminate.recv() => self.terminate(),
                Some(report) = reports.recv() => {
                    if self.slots.reported(report, sink.persistence)? {
                        self.slots.update_metrics(&self.runtime.resources);
                        advertise = true;
                    }
                }
                Some(event) = self.events.recv() => advertise |= self.event(event),
                _ = ticks.tick() => {
                    let stopped = runtime.resources.stopped();
                    if stopped && !self.slots.paused {
                        runtime.ready.send_replace(false);
                        for assignment in self.slots.entries.iter_mut().flatten() {
                            assignment.reject();
                        }
                    }
                    advertise |= mem::replace(&mut self.slots.paused, stopped) != stopped;
                    send(sink.outbox, Outgoing::Heartbeat(self.slots.heartbeat()))?;
                }
                message = receive_message(stream) => {
                    let message = message?.context("worker session stream ended")?;
                    self.control(sink, message)?;
                }
            }
        }
    }

    fn control(&mut self, sink: SessionSink<'_>, message: Incoming) -> Result<()> {
        match message {
            Incoming::AssignJob(assign) => {
                self.slots.assign(
                    sink,
                    &self.runtime.resources,
                    self.mode,
                    assign,
                    |index, assign, token, launch| {
                        slot::spawn(
                            self.runtime.clone(),
                            index,
                            assign,
                            token,
                            launch,
                            self.events_tx.clone(),
                        )
                    },
                )?;
            }
            Incoming::LeaseRenewed(renewed) => {
                self.slots.renew(renewed, sink.revision, sink.persistence)?;
            }
            Incoming::CancelJob(cancel) => self.slots.cancel(cancel),
            Incoming::Sysrq(sysrq) => {
                if let Some((_, assignment)) = self.slots.find(sysrq.job_id, sysrq.attempt)
                    && let Work::Running(handle) = &assignment.work
                    && handle.sysrq.try_send(sysrq.key).is_err()
                {
                    tracing::debug!("worker slot could not queue Sysrq");
                }
            }
            Incoming::Drain(_) => self.drain(),
            Incoming::UpgradeRequired(required) => self.upgrade(&required.minimum_worker_version),
            Incoming::Welcome(_) => tracing::debug!("ignoring duplicate Welcome"),
        }
        Ok(())
    }

    fn event(&mut self, event: slot::Event) -> bool {
        match event {
            slot::Event::Finished(index, result) => self.slots.finished(index, result),
            slot::Event::Started(index, job_id, attempt) => {
                self.slots.started(index, job_id, attempt);
                false
            }
            slot::Event::Unschedulable(index, job_id, attempt) => {
                self.slots
                    .unschedulable(index, job_id, attempt, Instant::now())
            }
            slot::Event::Drain => {
                self.drain();
                self.runtime
                    .kube
                    .as_ref()
                    .is_some_and(crate::kube::Controller::native_quarantined)
            }
        }
    }

    fn drain(&mut self) {
        if self.mode == Mode::Accepting {
            self.mode = Mode::Draining;
            self.runtime.ready.send_replace(false);
        }
    }

    fn upgrade(&mut self, version: &str) {
        if !self.upgrading {
            let minimum_worker_version = printable_version(version);
            tracing::warn!(%minimum_worker_version, "worker gateway requires an upgrade");
            self.upgrading = true;
            self.shutdown();
        }
    }

    fn terminate(&mut self) {
        if !mem::replace(&mut self.signalled, true) {
            self.shutdown();
        } else if matches!(self.mode, Mode::Grace(_)) {
            self.mode = Mode::Grace(Instant::now());
        }
    }

    fn shutdown_result(&self) -> Result<()> {
        if self.upgrading {
            bail!("worker upgrade required");
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        self.drain();
        if self.slots.deferred_start {
            self.mode = Mode::Preserving;
        } else if self.mode == Mode::Draining {
            self.mode = Mode::Grace(Instant::now() + self.runtime.config.worker.shutdown_grace);
        }
    }

    fn advance_shutdown(&mut self) {
        let now = Instant::now();
        match self.mode {
            Mode::Grace(deadline) if now >= deadline => {
                // Keep the session alive while slots stage BADHOST logs. Give
                // that separate phase a deadline too, so a down gateway or
                // storage service cannot block process shutdown indefinitely.
                for assignment in self.slots.entries.iter().flatten() {
                    assignment.stop(CancelMode::Badhost);
                }
                let grace = self
                    .runtime
                    .config
                    .worker
                    .shutdown_grace
                    .max(MIN_REPORT_GRACE);
                self.mode = Mode::Reporting(now + grace);
            }
            Mode::Reporting(deadline) if now >= deadline => {
                for assignment in self.slots.entries.iter_mut().flatten() {
                    assignment.reject();
                }
                self.mode = Mode::Discarding;
            }
            _ => {}
        }
    }

    fn shutdown_deadline(&self) -> Option<Instant> {
        match self.mode {
            Mode::Grace(deadline) | Mode::Reporting(deadline) => Some(deadline),
            _ => None,
        }
    }

    fn exit(&self) -> bool {
        match self.mode {
            Mode::Grace(_) | Mode::Reporting(_) => self.slots.entries.iter().all(Option::is_none),
            Mode::Discarding => self
                .slots
                .entries
                .iter()
                .flatten()
                .all(|slot| matches!(slot.work, Work::Terminal { .. })),
            Mode::Preserving => true,
            _ => false,
        }
    }

    fn disconnected(&mut self) {
        self.runtime.ready.send_replace(false);
        self.slots.disconnected();
    }
}

fn printable_version(version: &str) -> String {
    version
        .chars()
        .filter(char::is_ascii_graphic)
        .take(MINIMUM_VERSION_LOG_LIMIT)
        .collect()
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => future::pending().await,
    }
}

struct Slots {
    entries: Vec<Option<Assignment>>,
    paused: bool,
    deferred_start: bool,
    cooldown_until: Option<Instant>,
}

impl Slots {
    fn new(count: u32) -> Self {
        Self {
            entries: (0..count).map(|_| None).collect(),
            paused: false,
            deferred_start: false,
            cooldown_until: None,
        }
    }

    fn recover(
        &mut self,
        index: u32,
        assign: AssignJob,
        charge: ResourceVector,
        start: Start,
        spawn: impl FnOnce(AssignJob) -> slot::Handle,
    ) -> Result<()> {
        ensure!(
            self.find(assign.job_id, assign.attempt).is_none(),
            "duplicate recovered assignment"
        );
        let entry = self
            .entries
            .get_mut(index as usize)
            .context("recovered slot exceeds configured slot count")?;
        ensure!(entry.is_none(), "duplicate recovered slot {index}");
        *entry = Some(Assignment {
            job_id: assign.job_id,
            attempt: assign.attempt,
            generation: assign.lease_id,
            // Recovery persists the latest generation but not its deadline.
            lease: Lease::AwaitingResume(None),
            charge,
            shadow: false,
            start,
            work: Work::Running(spawn(assign)),
        });
        Ok(())
    }

    fn free(&self) -> u32 {
        self.entries.iter().filter(|slot| slot.is_none()).count() as u32
    }

    fn remaining(&self, resources: &Resources) -> ResourceVector {
        resources.remaining(self.entries.iter().flatten().map(|slot| slot.charge))
    }

    fn update_metrics(&self, resources: &Resources) {
        resources.metrics(self.remaining(resources));
    }

    fn find(&mut self, job_id: u64, attempt: u32) -> Option<(u32, &mut Assignment)> {
        self.entries
            .iter_mut()
            .enumerate()
            .find_map(|(index, entry)| {
                entry
                    .as_mut()
                    .filter(|slot| (slot.job_id, slot.attempt) == (job_id, attempt))
                    .map(|slot| (index as u32, slot))
            })
    }

    fn at(&mut self, index: u32, job_id: u64, attempt: u32) -> Option<&mut Assignment> {
        self.entries
            .get_mut(index as usize)?
            .as_mut()
            .filter(|slot| (slot.job_id, slot.attempt) == (job_id, attempt))
    }

    fn assign(
        &mut self,
        sink: SessionSink<'_>,
        resources: &Resources,
        mode: Mode,
        mut assign: AssignJob,
        spawn: impl FnOnce(u32, AssignJob, CapabilityToken, slot::Launch) -> slot::Handle,
    ) -> Result<()> {
        let lease = Grant {
            id: assign.lease_id,
            expires_at: assign.lease_expires_at,
            token: mem::take(&mut assign.capability_token),
        };
        if let Some((index, assignment)) = self.find(assign.job_id, assign.attempt) {
            // A duplicate is not a second assignment, even while draining.
            // Only a newer generation can confirm resume via AssignJob.
            if lease.id > assignment.generation {
                assignment.renew(index, lease, sink.revision, sink.persistence)?;
            }
            return Ok(());
        }

        let idle = self.entries.iter().position(Option::is_none);
        let mode = if sink.native_quarantined() {
            Mode::Draining
        } else {
            mode
        };
        if mode != Mode::Accepting
            || assign.job_id == 0
            || assign.attempt == 0
            || (!sink.sends_resources() && idle.is_none())
        {
            return self.refuse(sink, resources, mode, &assign);
        }
        let Some((expiry, token)) = lease.validate() else {
            return self.refuse(sink, resources, mode, &assign);
        };
        if self.cooldown_until.is_some() {
            return self.reject(
                sink,
                resources,
                &assign,
                RejectReason::InsufficientResources,
            );
        }
        if self.deferred_start && assign.grant.is_none() {
            return self.reject(sink, resources, &assign, RejectReason::InvalidGrant);
        }
        if !sink.sends_resources() {
            assign.grant = None;
        }
        if let Some(runtime) = sink.persistence
            && let Err(reason) =
                resources.check_assignment(&assign, &runtime.config.worker.hostarch)
        {
            return self.reject(sink, resources, &assign, reason);
        }
        let route = match resources.route(&assign) {
            Ok(route) => route,
            Err(error) => {
                tracing::error!(%error, "cannot determine executor rollout state");
                Route::Stopped
            }
        };
        if route == Route::Stopped {
            return self.refuse(sink, resources, Mode::Draining, &assign);
        }
        let execution = if route == Route::Native {
            Execution::NativeKvm
        } else {
            Execution::Legacy
        };
        let remaining = self.remaining(resources);
        let charge = match assign
            .grant
            .as_ref()
            .map(|grant| resources.charge(grant, execution))
            .transpose()
        {
            Ok(charge) => charge.unwrap_or_else(|| resources.static_charge(execution)),
            Err(reason) => return self.reject(sink, resources, &assign, reason),
        };
        let enforce_static = resources.enforces_static_budget() || assign.grant.is_some();
        let Some(index) = idle.filter(|_| !enforce_static || resources::fits(charge, remaining))
        else {
            if !sink.sends_resources() {
                return self.refuse(sink, resources, mode, &assign);
            }
            return self.reject(
                sink,
                resources,
                &assign,
                RejectReason::InsufficientResources,
            );
        };
        let compare = if let Route::Compare(comparison) = route {
            Some(comparison)
        } else {
            None
        };
        let shadow_charge =
            if compare.is_some() && self.entries.iter().flatten().all(|entry| !entry.shadow) {
                assign
                    .grant
                    .as_ref()
                    .and_then(|grant| resources.shadow_charge(grant, charge, remaining))
            } else {
                None
            };
        if compare.is_some() && shadow_charge.is_none() {
            tracing::info!(
                job_id = assign.job_id,
                attempt = assign.attempt,
                "shadow replay not covered: independent capacity unavailable"
            );
        }
        let charge = shadow_charge.map_or(charge, |shadow| ResourceVector {
            cpu_millis: charge.cpu_millis + shadow.cpu_millis,
            memory_bytes: charge.memory_bytes + shadow.memory_bytes,
            disk_bytes: charge.disk_bytes + shadow.disk_bytes,
        });
        let start = if self.deferred_start {
            Start::Pending
        } else {
            send(
                sink.outbox,
                Outgoing::JobStarted(JobStarted {
                    job_id: assign.job_id,
                    attempt: assign.attempt,
                    slot: index as u32,
                }),
            )?;
            Start::Reported
        };
        let launch = slot::Launch {
            execution,
            shadow: compare.filter(|_| shadow_charge.is_some()),
            deadline: expiry.deadline,
            revision: sink.revision,
            pesign_admitted: sink.admits_pesign(),
        };
        self.entries[index] = Some(Assignment {
            job_id: assign.job_id,
            attempt: assign.attempt,
            generation: assign.lease_id,
            lease: Lease::Held(expiry),
            charge,
            shadow: shadow_charge.is_some(),
            start,
            work: Work::Running(spawn(index as u32, assign, token, launch)),
        });
        self.update_metrics(resources);
        if sink.sends_resources() && !self.deferred_start {
            self.advertise(sink, resources, mode)?;
        }
        Ok(())
    }

    fn refuse(
        &self,
        sink: SessionSink<'_>,
        resources: &Resources,
        mode: Mode,
        assign: &AssignJob,
    ) -> Result<()> {
        // W6: a refused assignment never reaches a slot or sends JobStarted.
        send(
            sink.outbox,
            Outgoing::JobFinished(JobFinished {
                job_id: assign.job_id,
                attempt: assign.attempt,
                outcome: JobOutcome::Badhost.into(),
                committed: false,
            }),
        )?;
        if mode == Mode::Accepting && self.free() != 0 {
            self.advertise(sink, resources, mode)?;
        }
        Ok(())
    }

    fn reject(
        &self,
        sink: SessionSink<'_>,
        resources: &Resources,
        assign: &AssignJob,
        reason: RejectReason,
    ) -> Result<()> {
        metrics::counter!("obsr_worker_resource_rejections_total", "reason" => reason.as_str_name())
            .increment(1);
        send(
            sink.outbox,
            Outgoing::RejectJob(RejectJob {
                job_id: assign.job_id,
                attempt: assign.attempt,
                lease_id: assign.lease_id,
                reason: reason.into(),
            }),
        )?;
        self.advertise(sink, resources, Mode::Accepting)?;
        Ok(())
    }

    fn advertise(&self, sink: SessionSink<'_>, resources: &Resources, mode: Mode) -> Result<bool> {
        if sink.native_quarantined() || self.paused || resources.stopped() {
            send(
                sink.outbox,
                Outgoing::Ready(Ready {
                    free_slots: 0,
                    free: sink.sends_resources().then(ResourceVector::default),
                }),
            )?;
            return Ok(true);
        }
        if mode != Mode::Accepting {
            return Ok(true);
        }
        if self
            .entries
            .iter()
            .flatten()
            .any(|slot| slot.start == Start::Scheduled && !matches!(slot.lease, Lease::Rejected))
        {
            // Ready subtracts locally started work. Let the dispatcher process
            // JobStarted first so it does not also subtract the same pending job.
            return Ok(false);
        }
        let cooled = self.cooldown_until.is_some();
        let started = || {
            self.entries
                .iter()
                .flatten()
                .filter(|slot| slot.start != Start::Pending)
        };
        send(
            sink.outbox,
            Outgoing::Ready(Ready {
                free_slots: if cooled {
                    0
                } else {
                    self.entries.len() as u32 - started().count() as u32
                },
                free: sink.sends_resources().then(|| {
                    if cooled {
                        ResourceVector::default()
                    } else {
                        resources.advertised(resources.remaining(started().map(|slot| slot.charge)))
                    }
                }),
            }),
        )?;
        Ok(true)
    }

    fn resume(&self) -> Vec<ResumeJob> {
        // W1: local termination doesn't release an attempt; JobFinished does.
        self.entries
            .iter()
            .flatten()
            .map(|slot| ResumeJob {
                job_id: slot.job_id,
                attempt: slot.attempt,
                lease_id: slot.generation,
            })
            .collect()
    }

    fn heartbeat(&self) -> Heartbeat {
        Heartbeat {
            slots: self
                .entries
                .iter()
                .enumerate()
                .map(|(index, slot)| {
                    let (state, job_id, attempt) = match slot {
                        Some(slot) => (SlotState::Busy, slot.job_id, slot.attempt),
                        None => (SlotState::Idle, 0, 0),
                    };
                    SlotStatus {
                        slot: index as u32,
                        state: state.into(),
                        job_id,
                        attempt,
                    }
                })
                .collect(),
        }
    }

    fn disconnected(&mut self) {
        for assignment in self.entries.iter_mut().flatten() {
            if let Work::Terminal { queued, .. } = &mut assignment.work {
                *queued = false;
            }
            if self.deferred_start && assignment.start == Start::Reported {
                assignment.start = Start::Scheduled;
            }
            if let Lease::Held(expiry) = assignment.lease {
                assignment.lease = Lease::AwaitingResume(Some(expiry.deadline));
                if let Work::Running(handle) = &assignment.work {
                    handle.lease.send_replace(None);
                }
            }
        }
    }

    fn renew(
        &mut self,
        renewed: LeaseRenewed,
        revision: u32,
        runtime: Option<&Runtime>,
    ) -> Result<()> {
        // W10: v1 doesn't yet carry cancellation in LeaseRenewed. Any cancel
        // supplied alongside a renewal follows the same `cancel` path.
        if let Some((index, assignment)) = self.find(renewed.job_id, renewed.attempt) {
            assignment.renew(
                index,
                Grant {
                    id: renewed.lease_id,
                    expires_at: renewed.lease_expires_at,
                    token: renewed.capability_token,
                },
                revision,
                runtime,
            )?;
        }
        Ok(())
    }

    fn cancel(&mut self, cancel: CancelJob) {
        let Ok(mode @ (CancelMode::Badhost | CancelMode::Kill | CancelMode::Discard)) =
            CancelMode::try_from(cancel.mode)
        else {
            tracing::debug!(mode = cancel.mode, "ignoring unknown worker cancel mode");
            return;
        };
        if let Some((_, assignment)) = self.find(cancel.job_id, cancel.attempt) {
            if mode == CancelMode::Discard {
                assignment.reject();
            } else {
                assignment.stop(mode);
            }
        }
    }

    fn started(&mut self, index: u32, job_id: u64, attempt: u32) {
        if let Some(slot) = self.at(index, job_id, attempt)
            && slot.start == Start::Pending
            && matches!(slot.work, Work::Running(_))
        {
            slot.start = Start::Scheduled;
        }
    }

    fn finished(&mut self, index: u32, result: JobFinished) -> bool {
        let Some(assignment) = self.at(index, result.job_id, result.attempt) else {
            return false;
        };
        if !matches!(assignment.work, Work::Running(_)) {
            return false;
        }
        assignment.work = Work::Terminal {
            report: Terminal::Finished(result),
            queued: false,
        };
        assignment.start != Start::Pending && self.cooldown_until.take().is_some()
    }

    fn unschedulable(&mut self, index: u32, job_id: u64, attempt: u32, now: Instant) -> bool {
        let Some(assignment) = self.at(index, job_id, attempt) else {
            return false;
        };
        if assignment.start != Start::Pending || !matches!(assignment.work, Work::Running(_)) {
            return false;
        }
        assignment.work = Work::Terminal {
            report: Terminal::Unschedulable,
            queued: false,
        };
        self.cooldown_until = Some(now + UNSCHEDULABLE_COOLDOWN);
        true
    }

    fn clear_elapsed_cooldown(&mut self, now: Instant) -> bool {
        if self.cooldown_until.is_some_and(|until| now >= until) {
            self.cooldown_until = None;
            true
        } else {
            false
        }
    }

    fn deadlines(&self, resume_deadline: Option<Instant>) -> impl Iterator<Item = Instant> + '_ {
        self.entries
            .iter()
            .flatten()
            .filter_map(move |slot| slot.deadline(resume_deadline))
    }

    fn expire(&mut self, resume_deadline: Option<Instant>, now: Instant) {
        for assignment in self.entries.iter_mut().flatten() {
            if assignment
                .deadline(resume_deadline)
                .is_some_and(|deadline| now >= deadline)
            {
                assignment.reject();
            }
        }
    }

    fn report_starts(&mut self, outbox: &Outbox) -> Result<bool> {
        if !self.deferred_start {
            return Ok(false);
        }
        let mut reported = false;
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if let Some(assignment) = entry
                && assignment.start == Start::Scheduled
                && matches!(assignment.lease, Lease::Held(_))
            {
                send(
                    outbox,
                    Outgoing::JobStarted(JobStarted {
                        job_id: assignment.job_id,
                        attempt: assignment.attempt,
                        slot: index as u32,
                    }),
                )?;
                assignment.start = Start::Reported;
                reported = true;
            }
        }
        Ok(reported)
    }

    fn report(&mut self, outbox: &Outbox) -> Result<()> {
        for assignment in self.entries.iter_mut().flatten() {
            if !matches!(assignment.lease, Lease::AwaitingResume(_))
                && let Work::Terminal { report, queued } = &mut assignment.work
                && !*queued
            {
                let (body, rejected_lease) = match report {
                    Terminal::Finished(result) => (Outgoing::JobFinished(*result), None),
                    Terminal::Unschedulable if matches!(assignment.lease, Lease::Held(_)) => (
                        Outgoing::RejectJob(RejectJob {
                            job_id: assignment.job_id,
                            attempt: assignment.attempt,
                            lease_id: assignment.generation,
                            reason: RejectReason::InsufficientResources.into(),
                        }),
                        Some(assignment.generation),
                    ),
                    Terminal::Unschedulable => continue,
                };
                Frame {
                    body: request(body),
                    receipt: Some(Receipt {
                        job_id: assignment.job_id,
                        attempt: assignment.attempt,
                        rejected_lease,
                    }),
                }
                .send(outbox)?;
                if rejected_lease.is_some() {
                    metrics::counter!(
                        "obsr_worker_resource_rejections_total",
                        "reason" => RejectReason::InsufficientResources.as_str_name()
                    )
                    .increment(1);
                }
                *queued = true;
            }
        }
        Ok(())
    }

    fn retire_rejected(&mut self, runtime: Option<&Runtime>) -> Result<bool> {
        if !self.deferred_start {
            return Ok(false);
        }
        let mut released = false;
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if let Some(Assignment {
                lease: Lease::Rejected,
                work:
                    Work::Terminal {
                        report: Terminal::Unschedulable,
                        queued: false,
                    },
                ..
            }) = entry
            {
                forget(runtime, index as u32)?;
                *entry = None;
                released = true;
            }
        }
        Ok(released)
    }

    fn reported(&mut self, receipt: Receipt, runtime: Option<&Runtime>) -> Result<bool> {
        if let Some((index, assignment)) = self.find(receipt.job_id, receipt.attempt)
            && matches!(assignment.work, Work::Terminal { queued: true, .. })
            && receipt
                .rejected_lease
                .is_none_or(|generation| generation == assignment.generation)
        {
            forget(runtime, index)?;
            let entry = &mut self.entries[index as usize];
            *entry = None;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn forget(runtime: Option<&Runtime>, index: u32) -> Result<()> {
    if let Some(runtime) = runtime {
        slot::forget(runtime, index).map_err(|source| PersistenceError { index, source })?;
    }
    Ok(())
}

struct Assignment {
    job_id: u64,
    attempt: u32,
    generation: u64,
    lease: Lease,
    charge: ResourceVector,
    shadow: bool,
    start: Start,
    work: Work,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    Pending,
    Scheduled,
    Reported,
}

enum Work {
    Running(slot::Handle),
    Terminal { report: Terminal, queued: bool },
}

enum Terminal {
    Finished(JobFinished),
    Unschedulable,
}

enum Lease {
    Held(Expiry),
    AwaitingResume(Option<Instant>),
    Rejected,
}

#[derive(Clone, Copy)]
struct Expiry {
    unix_seconds: u64,
    deadline: Instant,
}

struct Grant {
    id: u64,
    expires_at: u64,
    token: String,
}

impl Grant {
    fn validate(self) -> Option<(Expiry, CapabilityToken)> {
        let token = CapabilityToken::try_from(self.token).ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let remaining = Duration::from_secs(self.expires_at).checked_sub(now)?;
        if self.id == 0 || remaining.is_zero() {
            return None;
        }
        let deadline = Instant::now().checked_add(remaining)?;
        Some((
            Expiry {
                unix_seconds: self.expires_at,
                deadline,
            },
            token,
        ))
    }
}

impl Assignment {
    fn deadline(&self, resume_deadline: Option<Instant>) -> Option<Instant> {
        match &self.lease {
            Lease::Held(expiry) => Some(expiry.deadline),
            Lease::AwaitingResume(Some(deadline)) => {
                Some(resume_deadline.map_or(*deadline, |resume| (*deadline).min(resume)))
            }
            Lease::AwaitingResume(None) => resume_deadline,
            Lease::Rejected => None,
        }
    }

    fn renew(
        &mut self,
        index: u32,
        grant: Grant,
        revision: u32,
        runtime: Option<&Runtime>,
    ) -> Result<()> {
        let id = grant.id;
        match &self.lease {
            Lease::Rejected => return Ok(()),
            Lease::Held(Expiry { deadline, .. }) | Lease::AwaitingResume(Some(deadline))
                if Instant::now() >= *deadline =>
            {
                self.reject();
                return Ok(());
            }
            Lease::AwaitingResume(_) if id <= self.generation => return Ok(()),
            Lease::Held(expiry)
                if id == self.generation && grant.expires_at < expiry.unix_seconds =>
            {
                return Ok(());
            }
            _ if id < self.generation => return Ok(()),
            _ => {}
        }
        let Some((expiry, token)) = grant.validate() else {
            tracing::debug!("ignoring invalid lease renewal");
            if id > self.generation {
                // The previous generation has been superseded even if the
                // replacement credential is unusable.
                self.reject();
            }
            return Ok(());
        };
        if id != self.generation {
            if let Some(runtime) = runtime {
                slot::persist_lease(runtime, index, id)
                    .map_err(|source| PersistenceError { index, source })?;
            }
            if let Work::Terminal {
                report: Terminal::Unschedulable,
                queued,
            } = &mut self.work
            {
                *queued = false;
            }
        }
        if let Work::Running(handle) = &self.work {
            handle.resume(
                slot::LeaseConnection {
                    id,
                    revision,
                    deadline: expiry.deadline,
                },
                token,
            );
        }
        self.generation = id;
        self.lease = Lease::Held(expiry);
        Ok(())
    }

    fn reject(&mut self) {
        self.lease = Lease::Rejected;
        if let Work::Running(handle) = &self.work {
            handle.stop(CancelMode::Discard);
            handle.lease.send_replace(None);
        }
    }

    fn stop(&self, mode: CancelMode) {
        if let Work::Running(handle) = &self.work {
            handle.stop(mode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::ResourceGrant;
    use tokio::sync::watch;

    const JOB: u64 = 27;
    const ATTEMPT: u32 = 2;
    const GENERATION: u64 = 4;
    const TOKEN: &str = "obsrcap.fixture.original";
    const RENEWED: &str = "obsrcap.fixture.renewed";

    #[test]
    fn native_welcome_refuses_project_first_downgrades_but_accepts_pinned() -> Result<()> {
        let mut welcome = Welcome {
            session_id: "fixture".to_owned(),
            protocol_revision: RESOURCE_PROTOCOL_REVISION,
            heartbeat_interval: 1,
        };
        for revision in [1, RESOURCE_PROTOCOL_REVISION] {
            welcome.protocol_revision = revision;
            let error = validate_welcome(
                &welcome,
                PROJECT_BOOT_PROTOCOL_REVISION,
                Some(NativeBootPolicy::ProjectFirst),
            )
            .unwrap_err();
            assert!(error.to_string().contains("project-first requires"));
            validate_welcome(
                &welcome,
                PROJECT_BOOT_PROTOCOL_REVISION,
                Some(NativeBootPolicy::PinnedOnly),
            )?;
        }
        welcome.protocol_revision = PROJECT_BOOT_PROTOCOL_REVISION;
        validate_welcome(
            &welcome,
            PROJECT_BOOT_PROTOCOL_REVISION,
            Some(NativeBootPolicy::ProjectFirst),
        )?;
        Ok(())
    }

    struct Observe {
        lease: watch::Receiver<Option<slot::LeaseConnection>>,
        cap: watch::Receiver<CapabilityToken>,
        cancel: watch::Receiver<CancelMode>,
    }

    fn fixture() -> Result<(Slots, Observe)> {
        let (expiry, _) = grant(GENERATION, TOKEN)
            .validate()
            .context("invalid fixture grant")?;
        let (lease_tx, lease) = watch::channel(Some(slot::LeaseConnection {
            id: GENERATION,
            revision: 1,
            deadline: expiry.deadline,
        }));
        let (cap_tx, cap) = watch::channel(CapabilityToken::try_from(TOKEN.to_owned())?);
        let (cancel_tx, cancel) = watch::channel(CancelMode::Unspecified);
        let (sysrq, _) = mpsc::channel(1);
        let mut slots = Slots::new(1);
        slots.entries[0] = Some(Assignment {
            job_id: JOB,
            attempt: ATTEMPT,
            generation: GENERATION,
            lease: Lease::Held(expiry),
            charge: vector(1),
            shadow: false,
            start: Start::Reported,
            work: Work::Running(slot::Handle {
                lease: lease_tx,
                cap: cap_tx,
                cancel: cancel_tx,
                sysrq,
            }),
        });
        Ok((slots, Observe { lease, cap, cancel }))
    }

    fn vector(cpus: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: cpus * 1_000,
            memory_bytes: cpus * resources::MIB,
            disk_bytes: cpus * resources::MIB,
        }
    }

    fn resource_fixture() -> Resources {
        Resources::fixture(vector(2), vector(1))
    }

    fn legacy(outbox: &Outbox) -> SessionSink<'_> {
        SessionSink {
            outbox,
            revision: 1,
            advertised_pesign: false,
            persistence: None,
        }
    }

    fn rev2(outbox: &Outbox) -> SessionSink<'_> {
        SessionSink {
            outbox,
            revision: RESOURCE_PROTOCOL_REVISION,
            advertised_pesign: false,
            persistence: None,
        }
    }

    #[test]
    fn pesign_admission_requires_current_session_revision_and_hello_capability() {
        let (outbox, _receive) = mpsc::channel(1);
        assert!(!rev2(&outbox).admits_pesign());
        assert!(
            !SessionSink {
                advertised_pesign: true,
                ..legacy(&outbox)
            }
            .admits_pesign()
        );
        assert!(
            SessionSink {
                advertised_pesign: true,
                ..rev2(&outbox)
            }
            .admits_pesign()
        );
    }

    fn grant(id: u64, token: &str) -> Grant {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test system clock must be after the Unix epoch")
            .as_secs();
        Grant {
            id,
            expires_at: now + 600,
            token: token.to_owned(),
        }
    }

    fn renewed(id: u64, token: &str) -> LeaseRenewed {
        let grant = grant(id, token);
        LeaseRenewed {
            job_id: JOB,
            attempt: ATTEMPT,
            lease_id: grant.id,
            lease_expires_at: grant.expires_at,
            capability_token: grant.token,
        }
    }

    fn assign(job_id: u64, id: u64, token: &str) -> AssignJob {
        let grant = grant(id, token);
        AssignJob {
            job_id,
            attempt: ATTEMPT,
            lease_id: grant.id,
            lease_expires_at: grant.expires_at,
            capability_token: grant.token,
            ..Default::default()
        }
    }

    fn unexpected_start(_: u32, _: AssignJob, _: CapabilityToken, _: slot::Launch) -> slot::Handle {
        panic!("an assignment that wasn't accepted tried to start a slot")
    }

    fn kube_assignment(job_id: u64, token: &str) -> AssignJob {
        AssignJob {
            grant: Some(ResourceGrant {
                charged: Some(vector(1)),
                jobs: 1,
                cpu_limit_millis: 1_000,
            }),
            ..assign(job_id, GENERATION, token)
        }
    }

    fn take_handle(slots: &mut Slots) -> Result<slot::Handle> {
        let Work::Running(handle) = slots.entries[0]
            .take()
            .context("missing fixture slot")?
            .work
        else {
            bail!("fixture job must be running");
        };
        Ok(handle)
    }

    fn ready(free_slots: u32, free: ResourceVector) -> SessionRequest {
        request(Outgoing::Ready(Ready {
            free_slots,
            free: Some(free),
        }))
    }

    fn started() -> SessionRequest {
        request(Outgoing::JobStarted(JobStarted {
            job_id: JOB,
            attempt: ATTEMPT,
            slot: 0,
        }))
    }

    fn finished(committed: bool) -> JobFinished {
        JobFinished {
            job_id: JOB,
            attempt: ATTEMPT,
            outcome: if committed {
                JobOutcome::Succeeded
            } else {
                JobOutcome::Badhost
            }
            .into(),
            committed,
        }
    }

    #[test]
    fn short_lived_sessions_back_off_until_one_survives_a_heartbeat_interval() {
        let heartbeat = Duration::from_secs(5);
        let brief_session = Some((heartbeat - Duration::from_millis(1), heartbeat));
        let after_failed_handshake = next_reconnect_delay(Duration::ZERO, None);
        let after_brief_session = next_reconnect_delay(after_failed_handshake, brief_session);
        assert!(after_brief_session > after_failed_handshake);

        let after_flapping = (0..10).fold(after_brief_session, |delay, _| {
            next_reconnect_delay(delay, brief_session)
        });
        assert_eq!(after_flapping, RETRY_MAX);
        assert_eq!(
            next_reconnect_delay(after_flapping, Some((heartbeat, heartbeat))),
            after_failed_handshake,
        );
    }

    #[test]
    fn w1_finished_while_disconnected_is_reported_only_after_resume() -> Result<()> {
        let (mut slots, _) = fixture()?;
        slots.disconnected();
        slots.finished(0, finished(true));
        let (send, mut receive) = mpsc::channel(1);

        slots.report(&send)?;
        assert!(receive.try_recv().is_err());
        assert_eq!(
            slots.resume(),
            [ResumeJob {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id: GENERATION
            }]
        );
        assert_eq!(slots.free(), 0);

        slots.renew(renewed(GENERATION + 1, RENEWED), 1, None)?;
        slots.report(&send)?;
        let frame = receive.try_recv()?;
        assert_eq!(frame.body, request(Outgoing::JobFinished(finished(true))));
        assert!(slots.reported(
            frame.receipt.context("completion frame lacks receipt")?,
            None,
        )?);
        assert!(slots.resume().is_empty());
        assert_eq!(slots.free(), 1);
        Ok(())
    }

    #[test]
    fn w2_stale_renewal_cannot_resume_but_same_generation_can_rotate_live_capability() -> Result<()>
    {
        let (mut slots, observed) = fixture()?;
        slots.renew(renewed(GENERATION, RENEWED), 1, None)?;
        assert_eq!(observed.cap.borrow().as_str(), RENEWED);

        slots.disconnected();
        slots.renew(renewed(GENERATION, TOKEN), RESOURCE_PROTOCOL_REVISION, None)?;
        assert_eq!(*observed.lease.borrow(), None);
        assert_eq!(observed.cap.borrow().as_str(), RENEWED);

        slots.renew(
            renewed(GENERATION + 1, TOKEN),
            RESOURCE_PROTOCOL_REVISION,
            None,
        )?;
        assert_eq!(
            observed
                .lease
                .borrow()
                .map(|lease| (lease.id, lease.revision)),
            Some((GENERATION + 1, RESOURCE_PROTOCOL_REVISION))
        );
        assert_eq!(observed.cap.borrow().as_str(), TOKEN);
        Ok(())
    }

    #[test]
    fn w2_resume_timeout_discards_and_prevents_late_lease_renewal() -> Result<()> {
        let (mut slots, observed) = fixture()?;
        slots.disconnected();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(2);

        slots.expire(Some(deadline), now);
        assert_eq!(*observed.cancel.borrow(), CancelMode::Unspecified);
        slots.expire(Some(deadline), deadline);
        slots.renew(renewed(GENERATION + 1, RENEWED), 1, None)?;

        assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
        assert_eq!(*observed.lease.borrow(), None);
        assert_eq!(observed.cap.borrow().as_str(), TOKEN);
        Ok(())
    }

    #[test]
    fn disconnect_cannot_extend_an_expiring_lease() -> Result<()> {
        let (mut slots, observed) = fixture()?;
        let expiry = observed
            .lease
            .borrow()
            .context("lease must be held")?
            .deadline;
        slots.disconnected();
        let resume = expiry + Duration::from_secs(2);
        assert_eq!(slots.deadlines(Some(resume)).next(), Some(expiry));
        assert_eq!(slots.deadlines(None).next(), Some(expiry));
        slots.expire(None, expiry);
        slots.renew(
            renewed(GENERATION + 1, TOKEN),
            RESOURCE_PROTOCOL_REVISION,
            None,
        )?;
        assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
        assert!(observed.lease.borrow().is_none());
        Ok(())
    }

    #[test]
    fn w2_only_a_newer_assignment_can_resume_an_existing_slot_while_draining() -> Result<()> {
        let (mut slots, observed) = fixture()?;
        let (send, mut receive) = mpsc::channel(1);
        let resources = resource_fixture();
        let sink = rev2(&send);
        let mut duplicate = assign(JOB, GENERATION + 1, RENEWED);
        duplicate.grant = Some(ResourceGrant::default());
        slots.disconnected();

        slots.assign(
            sink,
            &resources,
            Mode::Draining,
            assign(JOB, GENERATION, RENEWED),
            unexpected_start,
        )?;
        assert_eq!(*observed.lease.borrow(), None);
        slots.assign(
            sink,
            &resources,
            Mode::Draining,
            duplicate,
            unexpected_start,
        )?;

        assert_eq!(
            observed
                .lease
                .borrow()
                .map(|lease| (lease.id, lease.revision)),
            Some((GENERATION + 1, RESOURCE_PROTOCOL_REVISION))
        );
        assert_eq!(observed.cap.borrow().as_str(), RENEWED);
        assert_eq!(slots.remaining(&resources), vector(1));
        assert!(
            receive.try_recv().is_err(),
            "resume must not report a second JobStarted"
        );
        Ok(())
    }

    #[test]
    fn w2_discard_targets_exact_attempt_and_cannot_be_weakened_or_resumed() -> Result<()> {
        let (mut slots, observed) = fixture()?;
        slots.disconnected();
        let cancel = |attempt, mode: CancelMode| CancelJob {
            job_id: JOB,
            attempt,
            mode: mode.into(),
        };
        slots.cancel(cancel(ATTEMPT - 1, CancelMode::Discard));
        assert_eq!(*observed.cancel.borrow(), CancelMode::Unspecified);

        slots.cancel(cancel(ATTEMPT, CancelMode::Discard));
        slots.cancel(cancel(ATTEMPT, CancelMode::Kill));
        slots.renew(renewed(GENERATION + 1, RENEWED), 1, None)?;
        assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
        assert_eq!(*observed.lease.borrow(), None);

        let (send, mut receive) = mpsc::channel(1);
        slots.finished(0, finished(false));
        slots.report(&send)?;
        assert_eq!(
            receive.try_recv()?.body,
            request(Outgoing::JobFinished(finished(false)))
        );
        Ok(())
    }

    #[test]
    fn w6_refuses_excess_draining_and_malformed_assignments_without_starting() -> Result<()> {
        let (occupied, _) = fixture()?;
        let known_job = JOB + 1;
        let resources = resource_fixture();
        for (mut slots, mode, token, expected_ready) in [
            (occupied, Mode::Accepting, TOKEN, false),
            (Slots::new(1), Mode::Draining, TOKEN, false),
            (Slots::new(1), Mode::Accepting, "unusable credential!", true),
        ] {
            let (send, mut receive) = mpsc::channel(2);
            slots.assign(
                legacy(&send),
                &resources,
                mode,
                assign(known_job, GENERATION + 1, token),
                unexpected_start,
            )?;
            let expected = JobFinished {
                job_id: known_job,
                ..finished(false)
            };
            assert_eq!(
                receive.try_recv()?.body,
                request(Outgoing::JobFinished(expected))
            );
            if expected_ready {
                assert_eq!(
                    receive.try_recv()?.body,
                    request(Outgoing::Ready(Ready {
                        free_slots: 1,
                        free: None,
                    }))
                );
            }
            assert!(
                receive.try_recv().is_err(),
                "refused assignment sent unexpected control messages"
            );
        }
        Ok(())
    }

    #[test]
    fn rev2_rejects_before_start_with_lease_checks_first_and_retains_only_admitted_jobs()
    -> Result<()> {
        let (mut slots, _) = fixture()?;
        let resources = resource_fixture();
        let (send, mut receive) = mpsc::channel(2);
        let sink = rev2(&send);
        let job = JOB + 1;
        let lease = GENERATION + 1;
        for (charge, token, mode, reason) in [
            (
                None,
                TOKEN,
                Mode::Accepting,
                Some(RejectReason::InvalidGrant),
            ),
            (
                Some(vector(3)),
                TOKEN,
                Mode::Accepting,
                Some(RejectReason::ExceedsCapacity),
            ),
            (
                Some(vector(1)),
                TOKEN,
                Mode::Accepting,
                Some(RejectReason::InsufficientResources),
            ),
            (None, "", Mode::Accepting, None),
            (None, TOKEN, Mode::Draining, None),
        ] {
            let mut new = assign(job, lease, token);
            new.grant = Some(ResourceGrant {
                charged: charge,
                jobs: 1,
                cpu_limit_millis: 1_000,
            });
            slots.assign(sink, &resources, mode, new, unexpected_start)?;
            let expected = match reason {
                Some(reason) => Outgoing::RejectJob(RejectJob {
                    job_id: job,
                    attempt: ATTEMPT,
                    lease_id: lease,
                    reason: reason.into(),
                }),
                None => Outgoing::JobFinished(JobFinished {
                    job_id: job,
                    ..finished(false)
                }),
            };
            assert_eq!(receive.try_recv()?.body, request(expected));
            if reason.is_some() {
                assert_eq!(
                    receive.try_recv()?.body,
                    request(Outgoing::Ready(Ready {
                        free_slots: 0,
                        free: Some(vector(1)),
                    }))
                );
            }
            assert!(receive.try_recv().is_err());
            assert_eq!(
                slots.resume(),
                [ResumeJob {
                    job_id: JOB,
                    attempt: ATTEMPT,
                    lease_id: GENERATION,
                }]
            );
        }
        Ok(())
    }

    #[test]
    fn legacy_assignment_ignores_grant_and_retains_static_charge_until_transport_receipt()
    -> Result<()> {
        let (mut slots, _) = fixture()?;
        let mut new = assign(JOB, GENERATION, TOKEN);
        new.grant = Some(ResourceGrant::default());
        let resources = resource_fixture();
        let (send, mut receive) = mpsc::channel(2);
        let handle = take_handle(&mut slots)?;
        slots.assign(
            legacy(&send),
            &resources,
            Mode::Accepting,
            new,
            |_, request, _, _| {
                assert!(request.grant.is_none());
                handle
            },
        )?;
        assert_eq!(
            receive.try_recv()?.body,
            request(Outgoing::JobStarted(JobStarted {
                job_id: JOB,
                attempt: ATTEMPT,
                slot: 0
            }))
        );
        slots.finished(0, finished(false));
        slots.report(&send)?;
        assert_eq!(slots.remaining(&resources), vector(1));
        let frame = receive.try_recv()?;
        assert_eq!(frame.body, request(Outgoing::JobFinished(finished(false))));
        let receipt = frame.receipt.context("completion frame lacks receipt")?;
        assert!(slots.reported(receipt, None)?);
        assert!(!slots.reported(receipt, None)?);
        assert_eq!(slots.remaining(&resources), vector(2));
        Ok(())
    }

    #[test]
    fn w9_drain_still_reports_completion_but_never_readvertises_the_slot() -> Result<()> {
        let (mut slots, observed) = fixture()?;
        let (send, mut receive) = mpsc::channel(2);
        let resources = resource_fixture();
        slots.advertise(legacy(&send), &resources, Mode::Draining)?;
        slots.finished(0, finished(true));
        slots.report(&send)?;

        let frame = receive.try_recv()?;
        assert_eq!(frame.body, request(Outgoing::JobFinished(finished(true))));
        assert!(slots.reported(
            frame.receipt.context("completion frame lacks receipt")?,
            None,
        )?);
        slots.advertise(legacy(&send), &resources, Mode::Draining)?;
        assert!(receive.try_recv().is_err());
        assert_eq!(*observed.cancel.borrow(), CancelMode::Unspecified);
        Ok(())
    }

    #[test]
    fn w1_transport_drop_before_transmission_preserves_result_for_next_session() -> Result<()> {
        let (mut slots, _) = fixture()?;
        slots.finished(0, finished(true));
        let (send, receive) = mpsc::channel(1);
        slots.report(&send)?;
        drop(receive);

        slots.disconnected();
        assert_eq!(slots.resume()[0].lease_id, GENERATION);
        slots.renew(renewed(GENERATION + 1, RENEWED), 1, None)?;
        let (send, mut receive) = mpsc::channel(1);
        slots.report(&send)?;
        assert_eq!(
            receive.try_recv()?.body,
            request(Outgoing::JobFinished(finished(true)))
        );
        Ok(())
    }

    #[test]
    fn kube_assignment_charges_physical_capacity_before_advertising_start() -> Result<()> {
        let (mut slots, _) = fixture()?;
        let handle = take_handle(&mut slots)?;
        slots.deferred_start = true;
        let resources = resource_fixture();
        let (send, mut receive) = mpsc::channel(2);
        let sink = rev2(&send);
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            kube_assignment(JOB, TOKEN),
            |_, _, _, _| handle,
        )?;
        assert!(receive.try_recv().is_err(), "pod has not scheduled");
        assert_eq!(slots.free(), 0);
        assert_eq!(slots.remaining(&resources), vector(1));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(receive.try_recv()?.body, ready(1, vector(2)));

        slots.started(0, JOB, ATTEMPT);
        assert!(slots.report_starts(sink.outbox)?);
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(receive.try_recv()?.body, started());
        assert_eq!(receive.try_recv()?.body, ready(0, vector(1)));
        Ok(())
    }

    #[test]
    fn kube_recovery_waits_for_fresh_lease_then_replays_start_before_ready() -> Result<()> {
        let resources = resource_fixture();
        for start in [Start::Pending, Start::Scheduled] {
            let (mut slots, observed) = fixture()?;
            slots.disconnected();
            let handle = take_handle(&mut slots)?;
            slots.deferred_start = true;
            let mut persisted = kube_assignment(JOB, "");
            persisted.lease_expires_at = 1;
            slots.recover(0, persisted, vector(1), start, |_| handle)?;
            slots.expire(None, Instant::now());
            let (send, mut receive) = mpsc::channel(2);
            let sink = rev2(&send);
            assert_eq!(slots.resume()[0].lease_id, GENERATION);
            slots.renew(renewed(GENERATION, TOKEN), sink.revision, None)?;
            assert_eq!(*observed.lease.borrow(), None);
            assert!(!slots.report_starts(sink.outbox)?);
            slots.advertise(sink, &resources, Mode::Accepting)?;
            if start == Start::Pending {
                assert_eq!(receive.try_recv()?.body, ready(1, vector(2)));
            } else {
                assert!(receive.try_recv().is_err(), "start lease is unconfirmed");
            }

            slots.renew(renewed(GENERATION + 1, RENEWED), sink.revision, None)?;
            assert_eq!(observed.cap.borrow().as_str(), RENEWED);
            assert_eq!(
                observed.lease.borrow().as_ref().map(|lease| lease.id),
                Some(GENERATION + 1),
            );
            let reported = slots.report_starts(sink.outbox)?;
            assert_eq!(reported, start == Start::Scheduled);
            if reported {
                slots.advertise(sink, &resources, Mode::Accepting)?;
                assert_eq!(receive.try_recv()?.body, started());
                assert_eq!(receive.try_recv()?.body, ready(0, vector(1)));
            }
            assert!(receive.try_recv().is_err());
        }
        Ok(())
    }

    #[test]
    fn kube_unschedulable_rejects_on_resumed_lease_and_cools_until_deadline() -> Result<()> {
        let (mut slots, _) = fixture()?;
        let handle = take_handle(&mut slots)?;
        slots.deferred_start = true;
        let resources = resource_fixture();
        let (send, mut receive) = mpsc::channel(3);
        let sink = rev2(&send);
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            kube_assignment(JOB, TOKEN),
            |_, _, _, _| handle,
        )?;
        let now = Instant::now();
        slots.disconnected();
        assert!(slots.unschedulable(0, JOB, ATTEMPT, now));
        slots.report(sink.outbox)?;
        assert!(
            receive.try_recv().is_err(),
            "must not reject with a stale lease"
        );
        assert_eq!(slots.resume()[0].lease_id, GENERATION);

        slots.renew(renewed(GENERATION + 1, RENEWED), sink.revision, None)?;
        slots.report(sink.outbox)?;
        slots.advertise(sink, &resources, Mode::Accepting)?;
        let frame = receive.try_recv()?;
        assert_eq!(
            frame.body,
            request(Outgoing::RejectJob(RejectJob {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id: GENERATION + 1,
                reason: RejectReason::InsufficientResources.into(),
            }))
        );
        assert_eq!(
            receive.try_recv()?.body,
            ready(0, ResourceVector::default())
        );
        assert!(slots.reported(
            frame.receipt.context("rejection frame lacks receipt")?,
            None,
        )?);
        assert!(slots.resume().is_empty());
        assert!(
            !slots.clear_elapsed_cooldown(now + UNSCHEDULABLE_COOLDOWN - Duration::from_secs(1))
        );
        assert!(slots.clear_elapsed_cooldown(now + UNSCHEDULABLE_COOLDOWN));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(receive.try_recv()?.body, ready(1, vector(2)));
        Ok(())
    }

    #[test]
    fn kube_cooldown_reopens_capacity_when_another_build_finishes() -> Result<()> {
        let (mut slots, _) = fixture()?;
        let (mut pending, _) = fixture()?;
        let handle = take_handle(&mut pending)?;
        slots.entries.push(None);
        slots.deferred_start = true;
        let resources = resource_fixture();
        let (send, mut receive) = mpsc::channel(2);
        let sink = rev2(&send);
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            kube_assignment(JOB + 1, TOKEN),
            |_, _, _, _| handle,
        )?;
        assert!(slots.unschedulable(1, JOB + 1, ATTEMPT, Instant::now()));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(
            receive.try_recv()?.body,
            ready(0, ResourceVector::default())
        );

        assert!(slots.finished(0, finished(true)));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(receive.try_recv()?.body, ready(1, vector(1)));
        Ok(())
    }

    #[test]
    fn upgrade_version_cannot_inject_control_sequences() {
        assert_eq!(printable_version("12.\n3\u{1b}\u{202e}.4"), "12.3.4");
        assert_eq!(printable_version(&"v".repeat(81)), "v".repeat(80));
    }
}
