//! Worker session ownership and capacity (W1, W2, W6, W9, W10).
//!
//! The slot runner owns result handling (W3–W5, W7, W8). A disconnect suspends
//! lease-bound RPCs, not the build. An unreported terminal event retains its
//! slot and resume tuple until the supervisor can send the terminal report.

use std::collections::hash_map::RandomState;
use std::future;
use std::hash::BuildHasher;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use obsr_proto::recipe_check::{
    AssignmentPayload, RecipeCheckFormat, assignment_payload, supports_ordinary,
};
use obsr_proto::worker::v1::{
    AssignJob, CancelJob, CancelMode, Heartbeat, Hello, JobFinished, JobOutcome, JobProgress,
    JobStarted, LeaseRenewed, Ready, RejectJob, RejectReason, ResourceVector, ResumeJob,
    SessionRequest, SessionResponse, SlotState, SlotStatus, Welcome, YoctoTask,
};
use obsr_proto::worker::v1::{
    session_request::Message as Outgoing, session_response::Message as Incoming,
};
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, YOCTO_CAPABILITY,
    YOCTO_PROTOCOL_REVISION, capability::CapabilityToken,
};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};
use tonic::Streaming;

use crate::executor::pesign;
use crate::gateway;
use crate::resources::disk::DiskPressure;
use crate::resources::{self, Execution, Resources};
use crate::rollout::Route;
use crate::{Runtime, slot};

const RETRY_MIN: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DISCONNECTED_FENCE_INTERVAL: Duration = Duration::from_secs(1);
const DISK_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_REPORT_GRACE: Duration = Duration::from_secs(1);
const MINIMUM_VERSION_LOG_LIMIT: usize = 80;
const DRAIN_REASON_LOG_LIMIT: usize = 80;
const UNSCHEDULABLE_COOLDOWN: Duration = Duration::from_secs(5 * 60);
const OUTBOX_UNAVAILABLE: &str = "worker session outbound stream is blocked or closed";
const PROGRESS_BUFFER: usize = 32;

/// Supervises one worker identity across sessions until instructed to exit.
///
/// # Errors
///
/// Returns an error if the SIGTERM listener cannot be installed, the gateway
/// version is incompatible, a host fault forces a drain, or Kubernetes session
/// state cannot be recovered or saved.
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
    telemetry: Option<&'a mpsc::Sender<ProgressFrame>>,
    revision: u32,
    advertised_pesign: bool,
    advertised_yocto: bool,
    advertised_yocto_checks: bool,
    recipe_checks: Option<&'a Runtime>,
    host_arch: &'a str,
    persistence: Option<&'a Runtime>,
    yocto: Option<(&'a crate::yocto::Host, &'a crate::config::WorkerConfig)>,
}

impl SessionSink<'_> {
    fn sends_resources(self) -> bool {
        self.revision >= RESOURCE_PROTOCOL_REVISION
    }

    fn withdraw_capacity(self) -> Result<()> {
        send(
            self.outbox,
            Outgoing::Ready(Ready {
                free_slots: 0,
                free: self.sends_resources().then(ResourceVector::default),
            }),
        )
    }

    fn admits_pesign(self) -> bool {
        self.sends_resources() && self.advertised_pesign
    }

    fn admits_yocto(self) -> bool {
        self.revision >= YOCTO_PROTOCOL_REVISION && self.advertised_yocto
    }

    fn yocto_session(self) -> crate::yocto::Session {
        crate::yocto::Session {
            revision: self.revision,
            yocto: self.advertised_yocto,
            checks: self.advertised_yocto_checks,
        }
    }

    fn validates_yocto(self, task: &YoctoTask) -> bool {
        self.yocto
            .is_some_and(|(host, config)| host.validate(task, config, self.yocto_session()).is_ok())
    }

    fn yocto_unavailable(self) -> bool {
        self.yocto.is_some() && !self.admits_yocto()
    }

    fn native_quarantined(self) -> bool {
        self.persistence
            .and_then(|runtime| runtime.kube.as_ref())
            .is_some_and(crate::kube::Controller::native_quarantined)
    }

    fn admits_disabled_checks(self) -> bool {
        self.recipe_checks
            .is_some_and(crate::recipe_checks::accepted)
    }
}

struct Frame {
    body: SessionRequest,
    receipt: Option<Receipt>,
}

struct ProgressFrame {
    body: JobProgress,
    lease: watch::Receiver<Option<slot::LeaseConnection>>,
    cancel: watch::Receiver<CancelMode>,
}

impl ProgressFrame {
    fn into_request(self) -> Option<SessionRequest> {
        (self.lease.has_changed().is_ok()
            && self.lease.borrow().is_some_and(|lease| {
                lease.id == self.body.lease_id && Instant::now() < lease.deadline
            })
            && *self.cancel.borrow() == CancelMode::Unspecified)
            .then(|| request(Outgoing::JobProgress(self.body)))
    }
}

struct Requests {
    control: mpsc::Receiver<Frame>,
    progress: mpsc::Receiver<ProgressFrame>,
    reported: mpsc::UnboundedSender<Receipt>,
}

impl Stream for Requests {
    type Item = SessionRequest;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if let Poll::Ready(control) = self.control.poll_recv(cx) {
            return Poll::Ready(control.map(|frame| {
                if let Some(receipt) = frame.receipt {
                    let _ = self.reported.send(receipt);
                }
                frame.body
            }));
        }
        while let Poll::Ready(Some(frame)) = self.progress.poll_recv(cx) {
            if let Some(body) = frame.into_request() {
                return Poll::Ready(Some(body));
            }
        }
        Poll::Pending
    }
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
            .map_err(|_| anyhow!(OUTBOX_UNAVAILABLE))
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
    telemetry: mpsc::Sender<ProgressFrame>,
    reports: mpsc::UnboundedReceiver<Receipt>,
    stream: Streaming<SessionResponse>,
    heartbeat: Duration,
    token_expires: Instant,
    revision: u32,
    advertised_pesign: bool,
    advertised_yocto: bool,
    advertised_yocto_checks: bool,
    advertised_recipe_checks: bool,
}

struct Opening {
    outbox: Outbox,
    requests: mpsc::Receiver<Frame>,
    revision: u32,
    advertised_pesign: bool,
    advertised_yocto: bool,
    advertised_yocto_checks: bool,
    advertised_recipe_checks: bool,
}

impl Opening {
    fn new(hello: &Hello) -> Self {
        // Leave room for simultaneous reports from every slot without letting
        // a stalled controller accumulate unbounded control messages.
        let (outbox, requests) = mpsc::channel(3 * hello.slots as usize + 16);
        Self {
            outbox,
            requests,
            revision: hello.protocol_revision,
            advertised_pesign: hello
                .capabilities
                .iter()
                .any(|label| label == pesign::CAPABILITY),
            advertised_yocto: hello
                .capabilities
                .iter()
                .any(|label| label == YOCTO_CAPABILITY),
            advertised_yocto_checks: hello
                .capabilities
                .iter()
                .any(|label| label == crate::yocto::CHECK_CAPABILITY),
            advertised_recipe_checks: hello
                .capabilities
                .iter()
                .any(|label| label == RecipeCheckFormat::Rpm.capability()),
        }
    }
}

async fn open(
    mut client: gateway::Client,
    token_expires: Instant,
    opening: Opening,
    native_kvm: bool,
) -> Result<Connection, HandshakeError> {
    let Opening {
        outbox,
        requests,
        revision,
        advertised_pesign,
        advertised_yocto,
        advertised_yocto_checks,
        advertised_recipe_checks,
    } = opening;
    let (reported, reports) = mpsc::unbounded_channel();
    let (telemetry, progress) = mpsc::channel(1);
    // Terminal reports have no gateway acknowledgment. Treat them as sent
    // only once the transport polls them, not while they merely sit in the queue.
    let response = if advertised_yocto {
        client
            .session(Requests {
                control: requests,
                progress,
                reported,
            })
            .await
    } else {
        client
            .session(ReceiverStream::new(requests).map(move |frame| {
                if let Some(receipt) = frame.receipt {
                    let _ = reported.send(receipt);
                }
                frame.body
            }))
            .await
    };
    let mut stream = response
        .map_err(|status| anyhow!("opening worker session: {:?}", status.code()))?
        .into_inner();
    while let Some(message) = receive_message(&mut stream).await? {
        match message {
            Incoming::Welcome(welcome) => {
                validate_welcome(&welcome, revision, native_kvm)?;
                return Ok(Connection {
                    outbox,
                    telemetry,
                    reports,
                    stream,
                    heartbeat: Duration::from_secs(u64::from(welcome.heartbeat_interval)),
                    token_expires,
                    revision: welcome.protocol_revision,
                    advertised_pesign,
                    advertised_yocto,
                    advertised_yocto_checks,
                    advertised_recipe_checks,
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

fn validate_welcome(welcome: &Welcome, advertised_revision: u32, native_kvm: bool) -> Result<()> {
    ensure!(
        !welcome.session_id.is_empty()
            && (1..=advertised_revision).contains(&welcome.protocol_revision)
            && welcome.heartbeat_interval != 0,
        "invalid worker session Welcome"
    );
    // Never resume a ProjectBoot result on a link that cannot represent it.
    // Retry as for a disconnect so leases and shutdown deadlines still advance.
    ensure!(
        !native_kvm || welcome.protocol_revision >= PROJECT_BOOT_PROTOCOL_REVISION,
        "native KVM requires worker protocol revision {PROJECT_BOOT_PROTOCOL_REVISION}"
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

#[derive(Clone, Copy)]
enum DrainSource {
    Server,
    Host,
}

struct Supervisor {
    runtime: Arc<Runtime>,
    slots: Slots,
    disk_ticks: time::Interval,
    events_tx: mpsc::UnboundedSender<slot::Event>,
    events: mpsc::UnboundedReceiver<slot::Event>,
    progress_tx: mpsc::Sender<slot::ProgressUpdate>,
    progress: mpsc::Receiver<slot::ProgressUpdate>,
    mode: Mode,
    drain_source: Option<DrainSource>,
    upgrading: bool,
    signalled: bool,
}

impl Supervisor {
    fn new(runtime: Arc<Runtime>, slots: u32) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (progress_tx, progress) = mpsc::channel(PROGRESS_BUFFER);
        let mut slots = Slots::new(slots);
        slots.deferred_start = runtime.kube.is_some();
        slots.disk = runtime
            .config
            .build
            .native_kvm
            .as_ref()
            .map(|native| DiskPressure::new(native.disk_low_percent, native.disk_high_percent));
        slots.update_metrics(&runtime.resources);
        let mut disk_ticks =
            time::interval_at(Instant::now() + DISK_SAMPLE_INTERVAL, DISK_SAMPLE_INTERVAL);
        disk_ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            runtime,
            slots,
            disk_ticks,
            events_tx,
            events,
            progress_tx,
            progress,
            mode: Mode::Accepting,
            drain_source: None,
            upgrading: false,
            signalled: false,
        }
    }

    fn sample_disk(&mut self) -> bool {
        self.slots
            .disk
            .as_mut()
            .is_some_and(|disk| disk.sample(&self.runtime.config.build.root_dir))
    }

    async fn recover(&mut self) -> Result<()> {
        let Some(controller) = &self.runtime.kube else {
            return Ok(());
        };
        for (index, assign, started) in controller.recover().await? {
            ensure!(
                assign.yocto_task.is_none(),
                "Yocto assignments cannot be recovered from Kubernetes"
            );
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
            let policy = assignment_payload(&assign);
            let disabled_checks = matches!(
                policy,
                Ok(AssignmentPayload::Ordinary { check: Some(false) })
            );
            let can_resume = policy.is_ok()
                && (!disabled_checks
                    || (crate::recipe_checks::accepted(&self.runtime)
                        && crate::executor::native::supports(
                            &assign.buildinfo,
                            &self.runtime.config.worker.hostarch,
                            false,
                        )));
            self.slots
                .recover(index, assign, charge, start, disabled_checks, |assign| {
                    slot::recover(self.runtime.clone(), index, assign, self.events_tx.clone())
                })?;
            if !can_resume && let Some(entry) = &mut self.slots.entries[index as usize] {
                entry.reject();
            }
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
        if !delay.is_zero() {
            self.during_connect(time::sleep(delay), terminate).await?;
            metrics::counter!("obsr_worker_reconnects_total").increment(1);
        }
        let gateway = self.runtime.gateway.clone();
        let timeout = Instant::now() + HANDSHAKE_TIMEOUT;
        let authenticated = self
            .during_connect(
                time::timeout_at(timeout, gateway.session_client()),
                terminate,
            )
            .await?;
        let (client, token_expires) = match authenticated
            .context("waiting for worker session handshake")
            .and_then(|result| result.context("worker session authentication unavailable"))
        {
            Ok(session) => session,
            Err(error) => return Some(Err(error.into())),
        };
        let mut hello = hello.clone();
        let native_active = self.runtime.resources.native_active();
        if (native_active.as_ref().is_ok_and(|active| *active) || self.runtime.kube.is_some())
            && crate::recipe_checks::accepted(&self.runtime)
        {
            hello.buildarch.retain(|arch| arch == &hello.hostarch);
            hello
                .capabilities
                .push(RecipeCheckFormat::Rpm.capability().to_owned());
        }
        if self.runtime.yocto.is_some()
            && self.runtime.config.yocto.as_ref().is_some_and(|settings| {
                settings.checks_qualified(self.runtime.config.build.vm_type)
            })
        {
            hello
                .capabilities
                .push(crate::yocto::CHECK_CAPABILITY.to_owned());
        }
        match native_active {
            Ok(true) => hello
                .capabilities
                .push(crate::executor::native::CAPABILITY.to_owned()),
            Ok(false) => {}
            Err(error) => tracing::error!(%error, "cannot advertise native rollout capability"),
        }
        self.sample_disk();
        let opening = match self.slots.queue_hello(&self.runtime.resources, hello) {
            Ok(opening) => opening,
            Err(error) => return Some(Err(error.into())),
        };
        let open = open(
            client,
            token_expires,
            opening,
            self.runtime.native_kvm.is_some(),
        );
        let connected = self
            .during_connect(time::timeout_at(timeout, open), terminate)
            .await?;
        Some(
            match connected.context("waiting for worker session handshake") {
                Ok(connection) => connection,
                Err(error) => Err(error.into()),
            },
        )
    }

    async fn during_connect<T>(
        &mut self,
        connecting: impl Future<Output = T>,
        terminate: &mut Signal,
    ) -> Option<T> {
        tokio::pin!(connecting);
        let mut fence = time::interval_at(
            Instant::now() + DISCONNECTED_FENCE_INTERVAL,
            DISCONNECTED_FENCE_INTERVAL,
        );
        fence.set_missed_tick_behavior(MissedTickBehavior::Skip);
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
                _ = fence.tick() => {
                    self.slots.refresh_pool(&self.runtime.resources);
                }
                _ = self.disk_ticks.tick(), if self.slots.disk.is_some() => {
                    self.sample_disk();
                }
                Some(event) = self.events.recv() => { self.event(event); }
                _ = terminate.recv() => self.terminate(),
                result = &mut connecting => return Some(result),
            }
        }
    }

    async fn serve(&mut self, connection: &mut Connection, terminate: &mut Signal) -> Result<()> {
        let Connection {
            outbox,
            telemetry,
            stream,
            reports,
            heartbeat,
            token_expires,
            revision,
            advertised_pesign,
            advertised_yocto,
            advertised_yocto_checks,
            advertised_recipe_checks,
        } = connection;
        let runtime = self.runtime.clone();
        let sink = SessionSink {
            outbox,
            telemetry: Some(telemetry),
            revision: *revision,
            advertised_pesign: *advertised_pesign,
            advertised_yocto: *advertised_yocto,
            advertised_yocto_checks: *advertised_yocto_checks,
            recipe_checks: advertised_recipe_checks.then_some(runtime.as_ref()),
            host_arch: &runtime.config.worker.hostarch,
            persistence: runtime.kube.is_some().then_some(runtime.as_ref()),
            yocto: runtime.yocto.as_ref().map(|host| (host, &runtime.config)),
        };
        // Hello describes what was offered; a resumed job still needs the
        // capability at the revision actually selected by Welcome.
        for slot in self.slots.entries.iter_mut().flatten() {
            if slot
                .yocto_task
                .as_ref()
                .is_some_and(|task| !sink.validates_yocto(task))
            {
                slot.reject();
            }
        }
        let (heartbeat, token_expires) = (*heartbeat, *token_expires);
        let now = Instant::now();
        if now >= token_expires {
            bail!("worker session access token expired");
        }
        let resume_deadline = now + heartbeat * 2;
        let mut ticks = time::interval_at(now + heartbeat, heartbeat);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        self.slots.refresh_pool(&runtime.resources);
        self.sample_disk();
        let mut advertise = true;
        let mut withdrawn = false;
        loop {
            self.advance_shutdown();
            if self.mode == Mode::Preserving {
                return Ok(());
            }
            if !withdrawn && self.drain_source.is_some() {
                sink.withdraw_capacity()?;
                withdrawn = true;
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
            if !withdrawn
                && advertise
                && self
                    .slots
                    .advertise(sink, &self.runtime.resources, self.mode)?
            {
                advertise = false;
                self.runtime.ready.send_replace(
                    self.mode == Mode::Accepting
                        && !sink.native_quarantined()
                        && !sink.yocto_unavailable()
                        && !self.slots.paused
                        && !self.slots.disk_paused()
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
                _ = self.disk_ticks.tick(), if self.slots.disk.is_some() => {
                    advertise |= self.sample_disk();
                }
                _ = ticks.tick() => {
                    let was_paused = self.slots.paused;
                    self.slots.send_heartbeat(sink.outbox, &runtime.resources)?;
                    advertise |= self.slots.paused != was_paused;
                }
                message = receive_message(stream) => {
                    let message = message?.context("worker session stream ended")?;
                    let was_paused = self.slots.paused;
                    let disk_was_paused = self.slots.disk_paused();
                    self.control(sink, message)?;
                    advertise |= self.slots.paused != was_paused
                        || self.slots.disk_paused() != disk_was_paused;
                }
                Some(update) = self.progress.recv() => self.slots.progress(sink, update),
            }
        }
    }

    fn control(&mut self, sink: SessionSink<'_>, message: Incoming) -> Result<()> {
        match message {
            Incoming::AssignJob(assign) => {
                if self.mode == Mode::Accepting
                    && self.slots.disk.is_some()
                    && self.slots.find(assign.job_id, assign.attempt).is_none()
                {
                    self.sample_disk();
                }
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
                            self.progress_tx.clone(),
                        )
                    },
                )?;
            }
            Incoming::LeaseRenewed(renewed) => {
                let resources = &self.runtime.resources;
                if let Some((_, slot)) = self.slots.find(renewed.job_id, renewed.attempt)
                    && !slot.session_compatible(sink, resources)
                {
                    slot.reject();
                }
                self.slots
                    .renew(resources, renewed, sink.revision, sink.persistence)?;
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
            Incoming::Drain(drain) => {
                if self.drain(DrainSource::Server) {
                    let reason = printable_drain_reason(&drain.reason);
                    tracing::warn!(source = "server", %reason, "worker entered drain");
                }
            }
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
            slot::Event::InvalidGrant(index, job_id, attempt) => {
                self.slots
                    .reject_start(index, job_id, attempt, RejectReason::InvalidGrant)
            }
            slot::Event::Drain(drain) => {
                if self.drain(DrainSource::Host) {
                    tracing::warn!(
                        source = "host",
                        reason = drain.reason,
                        slot = drain.slot,
                        job_id = drain.job_id,
                        attempt = drain.attempt,
                        "worker entered drain"
                    );
                }
                false
            }
        }
    }

    fn drain(&mut self, source: DrainSource) -> bool {
        // A server request must never downgrade a fault into a clean exit.
        if self.drain_source.is_none() || matches!(source, DrainSource::Host) {
            self.drain_source = Some(source);
        }
        if self.mode == Mode::Accepting {
            self.mode = Mode::Draining;
            self.runtime.ready.send_replace(false);
            true
        } else {
            false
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
        if matches!(self.drain_source, Some(DrainSource::Host)) {
            bail!("worker drained after a host fault");
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        self.runtime.ready.send_replace(false);
        if self.slots.deferred_start {
            self.mode = Mode::Preserving;
        } else if matches!(self.mode, Mode::Accepting | Mode::Draining) {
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
            Mode::Draining | Mode::Grace(_) | Mode::Reporting(_) => {
                self.slots.entries.iter().all(Option::is_none)
            }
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
        self.slots.refresh_pool(&self.runtime.resources);
    }
}

fn printable_version(version: &str) -> String {
    version
        .chars()
        .filter(char::is_ascii_graphic)
        .take(MINIMUM_VERSION_LOG_LIMIT)
        .collect()
}

fn printable_drain_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(DRAIN_REASON_LOG_LIMIT)
        .collect()
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => future::pending().await,
    }
}

#[derive(Clone, Copy)]
struct AssignmentId {
    job_id: u64,
    attempt: u32,
    lease_id: u64,
}

enum Admission {
    Accepted,
    Refused(Mode),
    Rejected(RejectReason),
    OutboxUnavailable,
}

struct Slots {
    entries: Vec<Option<Assignment>>,
    paused: bool,
    disk: Option<DiskPressure>,
    stop_epoch: usize,
    deferred_start: bool,
    cooldown_until: Option<Instant>,
}

impl Slots {
    fn new(count: u32) -> Self {
        Self {
            entries: (0..count).map(|_| None).collect(),
            paused: false,
            disk: None,
            stop_epoch: 0,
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
        disabled_checks: bool,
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
            disabled_checks,
            check_route: None,
            yocto_task: None,
            yocto_sequence: None,
            start,
            work: Work::Running(spawn(assign)),
        });
        Ok(())
    }

    fn free(&self) -> u32 {
        self.entries.iter().filter(|slot| slot.is_none()).count() as u32
    }

    fn disk_paused(&self) -> bool {
        self.disk.as_ref().is_some_and(DiskPressure::paused)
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

    fn observe_pool(&mut self, stopped: bool, stop_epoch: usize) {
        // A stop can have come and gone while the worker was disconnected.
        if stopped || stop_epoch != self.stop_epoch {
            for assignment in self.entries.iter_mut().flatten() {
                if !matches!(assignment.lease, Lease::Rejected) {
                    assignment.reject();
                }
            }
        }
        self.paused = stopped;
        self.stop_epoch = stop_epoch;
    }

    fn with_pool_fence<T>(
        &mut self,
        resources: &Resources,
        act: impl FnOnce(&mut Self) -> T,
    ) -> Option<T> {
        match resources.with_pool_fence(|stopped, stop_epoch| {
            self.observe_pool(stopped, stop_epoch);
            Ok(act(self))
        }) {
            Ok(value) => Some(value),
            Err(error) => {
                tracing::error!(%error, "cannot read shared rollout state");
                self.observe_pool(true, self.stop_epoch);
                None
            }
        }
    }

    fn refresh_pool(&mut self, resources: &Resources) {
        let _ = self.with_pool_fence(resources, |_| ());
    }

    fn assign(
        &mut self,
        sink: SessionSink<'_>,
        resources: &Resources,
        mode: Mode,
        mut assign: AssignJob,
        spawn: impl FnOnce(u32, AssignJob, CapabilityToken, slot::Launch) -> slot::Handle,
    ) -> Result<()> {
        let id = AssignmentId {
            job_id: assign.job_id,
            attempt: assign.attempt,
            lease_id: assign.lease_id,
        };
        let mode = if sink.native_quarantined() {
            Mode::Draining
        } else {
            mode
        };
        let existing = self
            .find(id.job_id, id.attempt)
            .map(|(_, slot)| slot.disabled_checks);
        if mode != Mode::Accepting && existing.is_none() {
            return self.refuse(sink, resources, mode, id);
        }
        let (yocto, check) =
            match assignment_kind(&assign, sink.yocto.is_some(), sink.admits_yocto()) {
                Ok(policy) => policy,
                Err(reason) if sink.sends_resources() => {
                    return self.reject(sink, resources, mode, id, reason);
                }
                Err(_) => return self.refuse(sink, resources, mode, id),
            };
        let disabled_checks = check == Some(false);
        if let Some(task) = &assign.yocto_task
            && !sink.validates_yocto(task)
        {
            if let Some((_, slot)) = self.find(id.job_id, id.attempt)
                && (!slot.session_compatible(sink, resources)
                    || (slot.has_yocto_exclusions() && id.lease_id >= slot.generation))
            {
                slot.reject();
            }
            return self.reject(sink, resources, mode, id, RejectReason::InvalidGrant);
        }
        let capability_allowed = supports_ordinary(RecipeCheckFormat::Rpm, check, |_| {
            sink.admits_disabled_checks()
        });
        if !capability_allowed || existing.is_some_and(|original| original != disabled_checks) {
            if !capability_allowed
                && let Some((_, slot)) = self.find(id.job_id, id.attempt)
                && slot.disabled_checks
            {
                slot.reject();
            }
            tracing::warn!(
                job_id = id.job_id,
                attempt = id.attempt,
                "{}",
                crate::recipe_checks::NATIVE_REQUIRED
            );
            if !sink.sends_resources() {
                return self.refuse(sink, resources, mode, id);
            }
            return self.reject(sink, resources, mode, id, RejectReason::InvalidGrant);
        }
        let lease = Grant {
            id: assign.lease_id,
            expires_at: assign.lease_expires_at,
            token: mem::take(&mut assign.capability_token),
        };
        if existing.is_some() {
            // A duplicate is not a second assignment, even while draining.
            // Only a newer generation can confirm resume via AssignJob.
            if let Some((_, slot)) = self.find(id.job_id, id.attempt) {
                if !slot.session_compatible(sink, resources) {
                    slot.reject();
                    return self.reject(sink, resources, mode, id, RejectReason::InvalidGrant);
                }
                match (slot.yocto_task.as_deref(), assign.yocto_task.as_ref()) {
                    (Some(old), Some(new)) if crate::yocto::same_check_policy(old, new) => {}
                    (None, None) => {}
                    _ => {
                        if id.lease_id >= slot.generation {
                            slot.reject();
                        }
                        return self.reject(sink, resources, mode, id, RejectReason::InvalidGrant);
                    }
                }
            }
            return self
                .with_pool_fence(resources, |slots| {
                    if let Some((index, assignment)) = slots.find(id.job_id, id.attempt)
                        && lease.id > assignment.generation
                    {
                        return assignment.renew(index, lease, sink.revision, sink.persistence);
                    }
                    Ok(())
                })
                .unwrap_or(Ok(()));
        }

        let idle = self.entries.iter().position(Option::is_none);
        if assign.job_id == 0 || assign.attempt == 0 || (!sink.sends_resources() && idle.is_none())
        {
            return self.refuse(sink, resources, mode, id);
        }
        let Some((expiry, token)) = lease.validate() else {
            return self.refuse(sink, resources, mode, id);
        };
        if self.disk_paused() && !sink.sends_resources() {
            return self.refuse(sink, resources, mode, id);
        }
        if self.disk_paused() || self.cooldown_until.is_some() {
            return self.reject(
                sink,
                resources,
                mode,
                id,
                RejectReason::InsufficientResources,
            );
        }
        if self.deferred_start && assign.grant.is_none() {
            return self.reject(sink, resources, mode, id, RejectReason::InvalidGrant);
        }
        if !sink.sends_resources() {
            assign.grant = None;
        }
        let pesign_admitted = sink.admits_pesign();
        if !yocto
            && let Err(reason) =
                resources.check_assignment(&assign, sink.host_arch, pesign_admitted)
        {
            return self.reject(sink, resources, mode, id, reason);
        }
        let check_route = (disabled_checks && sink.persistence.is_none())
            .then(|| resources.check_route(&assign))
            .flatten();
        let admission = match resources.admit(assign, |mut assign, route, stop_epoch, accept| {
            let stopped = route == Route::Stopped;
            self.observe_pool(stopped, stop_epoch);
            if stopped {
                return Ok(Admission::Refused(Mode::Draining));
            }
            if disabled_checks
                && sink.persistence.is_none()
                && (route != Route::Native || check_route.is_none())
            {
                tracing::warn!(
                    job_id = id.job_id,
                    attempt = id.attempt,
                    "{}",
                    crate::recipe_checks::NATIVE_REQUIRED
                );
                return Ok(Admission::Rejected(RejectReason::InvalidGrant));
            }
            let execution = if yocto {
                Execution::Yocto
            } else if route == Route::Native {
                Execution::NativeKvm
            } else {
                Execution::Legacy
            };
            let remaining = self.remaining(resources);
            let implicit_yocto_grant = assign.grant.is_none() && yocto;
            if let Some((_, config)) = sink.yocto
                && implicit_yocto_grant
            {
                assign.grant = Some(resources.yocto_grant(config));
            }
            let charge = match &assign.grant {
                Some(grant) => resources.charge(grant, execution),
                None => resources.static_charge(execution),
            };
            let charge = match charge {
                Ok(charge) => charge,
                Err(_) if !sink.sends_resources() => return Ok(Admission::Refused(mode)),
                Err(RejectReason::InvalidGrant) if implicit_yocto_grant => {
                    return Ok(Admission::Rejected(RejectReason::ExceedsCapacity));
                }
                Err(reason) => return Ok(Admission::Rejected(reason)),
            };
            if let Some((host, _)) = sink.yocto
                && let Err(reason) = host.admit(&assign, charge.disk_bytes)
            {
                return Ok(Admission::Rejected(reason));
            }
            let enforce_static = resources.enforces_static_budget() || assign.grant.is_some();
            let Some(index) =
                idle.filter(|_| !enforce_static || resources::fits(charge, remaining))
            else {
                return Ok(if sink.sends_resources() {
                    Admission::Rejected(RejectReason::InsufficientResources)
                } else {
                    Admission::Refused(mode)
                });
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
                    job_id = id.job_id,
                    attempt = id.attempt,
                    "shadow replay not covered: independent capacity unavailable"
                );
            }
            let charge = shadow_charge.map_or(charge, |shadow| ResourceVector {
                cpu_millis: charge.cpu_millis + shadow.cpu_millis,
                memory_bytes: charge.memory_bytes + shadow.memory_bytes,
                disk_bytes: charge.disk_bytes + shadow.disk_bytes,
            });
            // Once promotion is persisted, accepting the job cannot fail because
            // the outbound stream stopped taking messages.
            let defer_start = self.deferred_start
                || assign
                    .yocto_task
                    .as_ref()
                    .is_some_and(|task| !task.check_disabled_units.is_empty());
            let started = if defer_start {
                None
            } else {
                match sink.outbox.try_reserve() {
                    Ok(permit) => Some(permit),
                    Err(_) => return Ok(Admission::OutboxUnavailable),
                }
            };
            if Instant::now() >= expiry.deadline {
                return Ok(Admission::Refused(mode));
            }
            accept()?;
            if !yocto {
                let engine = if execution == Execution::NativeKvm {
                    "native-kvm"
                } else if sink
                    .persistence
                    .and_then(|runtime| runtime.config.kubernetes.as_ref())
                    .is_some_and(|kube| kube.native.is_some())
                {
                    "native-pod"
                } else {
                    "obs-build"
                };
                tracing::info!(
                    job_id = id.job_id,
                    attempt = id.attempt,
                    engine,
                    recipe_checks = check.unwrap_or(true),
                    recipe_check_source = if check.is_some() {
                        "buildinfo"
                    } else {
                        "default"
                    },
                    "accepted recipe check policy",
                );
            }
            let start = if let Some(permit) = started {
                permit.send(Frame {
                    body: request(Outgoing::JobStarted(JobStarted {
                        job_id: id.job_id,
                        attempt: id.attempt,
                        slot: index as u32,
                    })),
                    receipt: None,
                });
                Start::Reported
            } else {
                Start::Pending
            };
            let yocto_task = assign.yocto_task.take().map(Arc::new);
            let launch = slot::Launch {
                execution,
                shadow: compare.filter(|_| shadow_charge.is_some()),
                deadline: expiry.deadline,
                revision: sink.revision,
                pesign_admitted,
                yocto: yocto_task
                    .as_ref()
                    .map(|task| (Arc::clone(task), sink.yocto_session())),
            };
            self.entries[index] = Some(Assignment {
                job_id: id.job_id,
                attempt: id.attempt,
                generation: id.lease_id,
                lease: Lease::Held(expiry),
                charge,
                shadow: shadow_charge.is_some(),
                disabled_checks,
                check_route,
                yocto_task,
                yocto_sequence: yocto.then_some(0),
                start,
                work: Work::Running(spawn(index as u32, assign, token, launch)),
            });
            Ok(Admission::Accepted)
        }) {
            Ok(admission) => admission,
            Err(error) => {
                tracing::error!(%error, "cannot complete executor rollout admission");
                self.refresh_pool(resources);
                Admission::Refused(Mode::Draining)
            }
        };
        match admission {
            Admission::Accepted => {
                self.update_metrics(resources);
                if sink.sends_resources() && !self.deferred_start {
                    self.advertise(sink, resources, mode)?;
                }
                Ok(())
            }
            Admission::Refused(mode) => self.refuse(sink, resources, mode, id),
            Admission::Rejected(reason) => self.reject(sink, resources, mode, id, reason),
            Admission::OutboxUnavailable => bail!(OUTBOX_UNAVAILABLE),
        }
    }

    fn refuse(
        &self,
        sink: SessionSink<'_>,
        resources: &Resources,
        mode: Mode,
        id: AssignmentId,
    ) -> Result<()> {
        // W6: a refused assignment never reaches a slot or sends JobStarted.
        send(
            sink.outbox,
            Outgoing::JobFinished(JobFinished {
                job_id: id.job_id,
                attempt: id.attempt,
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
        mode: Mode,
        id: AssignmentId,
        reason: RejectReason,
    ) -> Result<()> {
        metrics::counter!("obsr_worker_resource_rejections_total", "reason" => reason.as_str_name())
            .increment(1);
        send(
            sink.outbox,
            Outgoing::RejectJob(RejectJob {
                job_id: id.job_id,
                attempt: id.attempt,
                lease_id: id.lease_id,
                reason: reason.into(),
            }),
        )?;
        if mode == Mode::Accepting {
            self.advertise(sink, resources, mode)?;
        }
        Ok(())
    }

    fn advertise(&self, sink: SessionSink<'_>, resources: &Resources, mode: Mode) -> Result<bool> {
        if sink.native_quarantined()
            || sink.yocto_unavailable()
            || self.paused
            || self.disk_paused()
            || resources.stopped()
        {
            sink.withdraw_capacity()?;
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

    fn queue_hello(&mut self, resources: &Resources, mut hello: Hello) -> Result<Opening> {
        let opening = Opening::new(&hello);
        let yocto = crate::yocto::Session {
            revision: opening.revision,
            yocto: opening.advertised_yocto,
            checks: opening.advertised_yocto_checks,
        };
        for slot in self.entries.iter_mut().flatten() {
            if (slot.disabled_checks
                && (!opening.advertised_recipe_checks
                    || slot
                        .check_route
                        .as_ref()
                        .is_some_and(|key| !resources.check_route_available(key))))
                || slot
                    .yocto_task
                    .as_ref()
                    .is_some_and(|task| yocto.validate(task).is_err())
            {
                slot.reject();
            }
        }
        self.with_pool_fence(resources, |slots| {
            hello.resume = slots.resume();
            send(&opening.outbox, Outgoing::Hello(mem::take(&mut hello)))
        })
        .unwrap_or_else(|| {
            hello.resume.clear();
            send(&opening.outbox, Outgoing::Hello(hello))
        })?;
        Ok(opening)
    }

    fn resume(&self) -> Vec<ResumeJob> {
        // W1: keep unreported terminal work, but never request a fenced lease.
        self.entries
            .iter()
            .flatten()
            .filter(|slot| !matches!(slot.lease, Lease::Rejected))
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
                .filter_map(|(index, slot)| {
                    let (state, job_id, attempt) = match slot {
                        // Teardown still occupies local capacity; it must not
                        // ask the dispatcher to renew the rejected attempt.
                        Some(slot) if matches!(slot.lease, Lease::Rejected) => return None,
                        Some(slot) => (SlotState::Busy, slot.job_id, slot.attempt),
                        None => (SlotState::Idle, 0, 0),
                    };
                    Some(SlotStatus {
                        slot: index as u32,
                        state: state.into(),
                        job_id,
                        attempt,
                    })
                })
                .collect(),
        }
    }

    fn send_heartbeat(&mut self, outbox: &Outbox, resources: &Resources) -> Result<()> {
        self.with_pool_fence(resources, |slots| {
            send(outbox, Outgoing::Heartbeat(slots.heartbeat()))
        })
        .unwrap_or_else(|| send(outbox, Outgoing::Heartbeat(self.heartbeat())))
    }

    fn disconnected(&mut self) {
        for assignment in self.entries.iter_mut().flatten() {
            if let Work::Terminal { queued, .. } = &mut assignment.work {
                *queued = false;
            }
            if (self.deferred_start || assignment.has_yocto_exclusions())
                && assignment.start == Start::Reported
            {
                assignment.start = Start::Scheduled;
            }
            if let Lease::Held(expiry) = assignment.lease {
                assignment.lease = Lease::AwaitingResume(Some(expiry.deadline));
                if let Work::Running(handle) = &assignment.work {
                    handle.disconnect();
                }
            }
        }
    }

    fn renew(
        &mut self,
        resources: &Resources,
        renewed: LeaseRenewed,
        revision: u32,
        runtime: Option<&Runtime>,
    ) -> Result<()> {
        // W10: v1 doesn't yet carry cancellation in LeaseRenewed. Any cancel
        // supplied alongside a renewal follows the same `cancel` path.
        self.with_pool_fence(resources, |slots| {
            if let Some((index, assignment)) = slots.find(renewed.job_id, renewed.attempt) {
                return assignment.renew(
                    index,
                    Grant {
                        id: renewed.lease_id,
                        expires_at: renewed.lease_expires_at,
                        token: renewed.capability_token,
                    },
                    revision,
                    runtime,
                );
            }
            Ok(())
        })
        .unwrap_or(Ok(()))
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

    fn progress(&mut self, sink: SessionSink<'_>, update: slot::ProgressUpdate) {
        let Some(telemetry) = sink.telemetry.filter(|_| sink.admits_yocto()) else {
            return;
        };
        let mut body = update.body;
        let Some(assignment) = self.at(update.slot, body.job_id, body.attempt) else {
            return;
        };
        let Work::Running(handle) = &assignment.work else {
            return;
        };
        if assignment.generation != body.lease_id
            || !matches!(assignment.lease, Lease::Held(expiry) if Instant::now() < expiry.deadline)
            || assignment.start != Start::Reported
            || *handle.cancel.borrow() != CancelMode::Unspecified
        {
            return;
        }
        if let Some(sequence) = &mut assignment.yocto_sequence
            && let Some(next) = sequence.checked_add(1)
            && let Ok(permit) = telemetry.try_reserve()
        {
            *sequence = next;
            body.sequence = next;
            permit.send(ProgressFrame {
                body,
                lease: handle.lease.subscribe(),
                cancel: handle.cancel.subscribe(),
            });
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
        if !self.reject_start(index, job_id, attempt, RejectReason::InsufficientResources) {
            return false;
        }
        self.cooldown_until = Some(now + UNSCHEDULABLE_COOLDOWN);
        true
    }

    fn reject_start(
        &mut self,
        index: u32,
        job_id: u64,
        attempt: u32,
        reason: RejectReason,
    ) -> bool {
        let Some(assignment) = self.at(index, job_id, attempt) else {
            return false;
        };
        if assignment.start != Start::Pending || !matches!(assignment.work, Work::Running(_)) {
            return false;
        }
        assignment.work = Work::Terminal {
            report: Terminal::Rejected(reason),
            queued: false,
        };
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
                    Terminal::Rejected(reason) if matches!(assignment.lease, Lease::Held(_)) => (
                        Outgoing::RejectJob(RejectJob {
                            job_id: assignment.job_id,
                            attempt: assignment.attempt,
                            lease_id: assignment.generation,
                            reason: (*reason).into(),
                        }),
                        Some(assignment.generation),
                    ),
                    Terminal::Rejected(_) => continue,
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
                if let Terminal::Rejected(reason) = report {
                    metrics::counter!(
                        "obsr_worker_resource_rejections_total",
                        "reason" => reason.as_str_name()
                    )
                    .increment(1);
                }
                *queued = true;
            }
        }
        Ok(())
    }

    fn retire_rejected(&mut self, runtime: Option<&Runtime>) -> Result<bool> {
        let mut released = false;
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if let Some(Assignment {
                lease: Lease::Rejected,
                work:
                    Work::Terminal {
                        report: Terminal::Rejected(_),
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

fn assignment_kind(
    assign: &AssignJob,
    dedicated: bool,
    negotiated: bool,
) -> Result<(bool, Option<bool>), RejectReason> {
    match assignment_payload(assign) {
        Ok(AssignmentPayload::Yocto(_)) if dedicated && negotiated => Ok((true, None)),
        Ok(AssignmentPayload::Ordinary { check }) if !dedicated => Ok((false, check)),
        _ => Err(RejectReason::InvalidGrant),
    }
}

struct Assignment {
    job_id: u64,
    attempt: u32,
    generation: u64,
    lease: Lease,
    charge: ResourceVector,
    shadow: bool,
    disabled_checks: bool,
    check_route: Option<crate::rollout::CheckRoute>,
    yocto_task: Option<Arc<YoctoTask>>,
    yocto_sequence: Option<u64>,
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
    Rejected(RejectReason),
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
        let reference = Instant::now();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let remaining = Duration::from_secs(self.expires_at).checked_sub(now)?;
        if self.id == 0 || remaining.is_zero() {
            return None;
        }
        let deadline = reference.checked_add(remaining)?;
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
    fn has_yocto_exclusions(&self) -> bool {
        self.yocto_task
            .as_ref()
            .is_some_and(|task| !task.check_disabled_units.is_empty())
    }

    fn session_compatible(&self, sink: SessionSink<'_>, resources: &Resources) -> bool {
        (!self.disabled_checks
            || (sink.admits_disabled_checks()
                && self
                    .check_route
                    .as_ref()
                    .is_none_or(|key| resources.check_route_available(key))))
            && self
                .yocto_task
                .as_ref()
                .is_none_or(|task| sink.validates_yocto(task))
    }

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
            _ if self.yocto_sequence.is_some() && revision < YOCTO_PROTOCOL_REVISION => {
                self.reject();
                return Ok(());
            }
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
                report: Terminal::Rejected(_),
                queued,
            } = &mut self.work
            {
                *queued = false;
            }
            if let Some(sequence) = &mut self.yocto_sequence {
                *sequence = 0;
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
            handle.invalidate();
        }
    }

    fn stop(&self, mode: CancelMode) {
        if let Work::Running(handle) = &self.work {
            handle.stop(mode);
        }
    }
}

#[cfg(all(test, feature = "mbt"))]
mod replay;

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::ResourceGrant;

    const JOB: u64 = 27;
    const ATTEMPT: u32 = 2;
    const GENERATION: u64 = 4;
    const TOKEN: &str = "obsrcap.fixture.original";
    const RENEWED: &str = "obsrcap.fixture.renewed";

    #[test]
    fn native_welcome_refuses_downgrades_but_legacy_still_negotiates() -> Result<()> {
        let mut welcome = Welcome {
            session_id: "fixture".to_owned(),
            protocol_revision: RESOURCE_PROTOCOL_REVISION,
            heartbeat_interval: 1,
        };
        for revision in [1, RESOURCE_PROTOCOL_REVISION] {
            welcome.protocol_revision = revision;
            let error =
                validate_welcome(&welcome, PROJECT_BOOT_PROTOCOL_REVISION, true).unwrap_err();
            assert!(error.to_string().contains("native KVM requires"));
            validate_welcome(&welcome, RESOURCE_PROTOCOL_REVISION, false)?;
        }
        welcome.protocol_revision = PROJECT_BOOT_PROTOCOL_REVISION;
        validate_welcome(&welcome, PROJECT_BOOT_PROTOCOL_REVISION, true)?;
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
            disabled_checks: false,
            check_route: None,
            yocto_task: None,
            yocto_sequence: None,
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

    #[test]
    fn initial_and_reconnect_hello_advertise_configured_architectures() -> Result<()> {
        let mut config: crate::config::WorkerConfig = serde_saphyr::from_str(
            r#"
worker: {id: worker, pool: test, hostarch: x86_64}
gateway: {url: 'https://gateway.example'}
oidc: {issuer: 'https://idp.example', client_id: test, client_secret_file: /unused}
storage: {trusted_origins: ['https://storage.example']}
build: {root_dir: /unused/build, vm_type: kvm, native_kvm: {}}
cache: {dir: /unused/cache}
"#,
        )?;
        let resources = resource_fixture();
        for (native_kvm, expected) in [
            (config.build.native_kvm.take(), &["x86_64"][..]),
            (None, &["x86_64", "i586", "i686"][..]),
        ] {
            config.build.native_kvm = native_kvm;
            let base = crate::hostinfo::hello(&config)?;
            let (mut slots, _observed) = fixture()?;
            let mut assignment = slots.entries[0].take();

            for reconnect in [false, true] {
                if reconnect {
                    slots.entries[0] = assignment.take();
                    slots.disconnected();
                }
                let mut opening = slots.queue_hello(&resources, base.clone())?;
                let Some(Outgoing::Hello(hello)) = opening.requests.try_recv()?.body.message else {
                    bail!("expected Hello");
                };
                assert_eq!(hello.buildarch, expected);
                assert_eq!(
                    hello.resume.first().map(|job| job.job_id),
                    reconnect.then_some(JOB)
                );
            }
        }
        Ok(())
    }

    fn shared_pool_fixture() -> Result<(tempfile::TempDir, Resources, Resources)> {
        let state = tempfile::tempdir()?;
        let pool = state.path().join("pool");
        let worker = Resources::rollout_fixture(vector(2), vector(1), &pool)?;
        let operator = Resources::rollout_fixture(vector(2), vector(1), &pool)?;
        Ok((state, worker, operator))
    }

    fn legacy(outbox: &Outbox) -> SessionSink<'_> {
        SessionSink {
            outbox,
            telemetry: None,
            revision: 1,
            advertised_pesign: false,
            advertised_yocto: false,
            advertised_yocto_checks: false,
            recipe_checks: None,
            host_arch: "x86_64",
            persistence: None,
            yocto: None,
        }
    }

    fn rev2(outbox: &Outbox) -> SessionSink<'_> {
        SessionSink {
            outbox,
            telemetry: None,
            revision: RESOURCE_PROTOCOL_REVISION,
            advertised_pesign: false,
            advertised_yocto: false,
            advertised_yocto_checks: false,
            recipe_checks: None,
            host_arch: "x86_64",
            persistence: None,
            yocto: None,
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
            buildinfo: b"<buildinfo/>".to_vec(),
            ..Default::default()
        }
    }

    fn unexpected_start(_: u32, _: AssignJob, _: CapabilityToken, _: slot::Launch) -> slot::Handle {
        panic!("an assignment that wasn't accepted tried to start a slot")
    }

    fn sample_disk_use(slots: &mut Slots, percent: u64) -> bool {
        slots
            .disk
            .as_mut()
            .expect("fixture has disk watermarks")
            .sample_with(std::path::Path::new("."), |_| {
                Ok((100, 100 - percent, 4096))
            })
    }

    #[test]
    fn disk_pressure_rejects_late_assignments_without_fencing_work() -> Result<()> {
        let (mut slots, observe) = fixture()?;
        slots.entries.push(None);
        slots.disk = Some(DiskPressure::new(75, 85));
        let (outbox, mut rx) = mpsc::channel(8);
        let sink = rev2(&outbox);
        let resources = resource_fixture();

        assert!(!sample_disk_use(&mut slots, 84));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(rx.try_recv()?.body, ready(1, vector(1)));
        assert!(sample_disk_use(&mut slots, 85));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        let zero = ready(0, ResourceVector::default());
        assert_eq!(rx.try_recv()?.body, zero);

        let late_job = JOB + 1;
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            assign(late_job, GENERATION, TOKEN),
            unexpected_start,
        )?;
        assert_eq!(
            rx.try_recv()?.body,
            request(Outgoing::RejectJob(RejectJob {
                job_id: late_job,
                attempt: ATTEMPT,
                lease_id: GENERATION,
                reason: RejectReason::InsufficientResources.into(),
            })),
        );
        assert_eq!(rx.try_recv()?.body, zero);
        slots.assign(
            legacy(&outbox),
            &resources,
            Mode::Accepting,
            assign(late_job, GENERATION, TOKEN),
            unexpected_start,
        )?;
        assert!(matches!(
            rx.try_recv()?.body.message,
            Some(Outgoing::JobFinished(result))
                if result.job_id == late_job && result.outcome == i32::from(JobOutcome::Badhost)
        ));
        assert_eq!(
            rx.try_recv()?.body,
            request(Outgoing::Ready(Ready {
                free_slots: 0,
                free: None
            })),
        );

        slots.send_heartbeat(&outbox, &resources)?;
        let Some(Outgoing::Heartbeat(heartbeat)) = rx.try_recv()?.body.message else {
            bail!("expected a heartbeat during disk pressure");
        };
        assert_eq!(heartbeat.slots[0].job_id, JOB);
        assert_eq!(heartbeat.slots[0].state, i32::from(SlotState::Busy));
        slots.disconnected();
        assert_eq!(slots.resume()[0].job_id, JOB);
        assert!(!sample_disk_use(&mut slots, 80));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(rx.try_recv()?.body, zero);
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            assign(JOB, GENERATION + 1, RENEWED),
            unexpected_start,
        )?;
        assert_eq!(
            observe.lease.borrow().as_ref().map(|lease| lease.id),
            Some(GENERATION + 1)
        );
        assert_eq!(*observe.cancel.borrow(), CancelMode::Unspecified);
        slots.finished(0, finished(true));
        slots.report(&outbox)?;
        let terminal = rx.try_recv()?;
        assert_eq!(
            terminal.body,
            request(Outgoing::JobFinished(finished(true)))
        );
        slots.reported(terminal.receipt.context("missing terminal receipt")?, None)?;
        assert_eq!(slots.free(), 2);
        Ok(())
    }

    #[test]
    fn idle_disk_recovery_advertises_capacity_without_bypassing_cooldown() -> Result<()> {
        let (outbox, mut rx) = mpsc::channel(4);
        let mut slots = Slots::new(1);
        slots.disk = Some(DiskPressure::new(75, 85));
        let sink = rev2(&outbox);
        let resources = resource_fixture();
        assert!(sample_disk_use(&mut slots, 85));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(rx.try_recv()?.body, ready(0, ResourceVector::default()));
        assert!(!sample_disk_use(&mut slots, 80));

        let now = Instant::now();
        slots.cooldown_until = Some(now);
        assert!(sample_disk_use(&mut slots, 75));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(rx.try_recv()?.body, ready(0, ResourceVector::default()));
        assert!(slots.clear_elapsed_cooldown(now));
        slots.advertise(sink, &resources, Mode::Accepting)?;
        assert_eq!(rx.try_recv()?.body, ready(1, vector(2)));
        let handle = take_handle(&mut fixture()?.0)?;
        slots.assign(
            sink,
            &resources,
            Mode::Accepting,
            assign(JOB, GENERATION, TOKEN),
            |_, _, _, _| handle,
        )?;
        assert_eq!(rx.try_recv()?.body, started());
        assert_eq!(rx.try_recv()?.body, ready(0, vector(1)));
        Ok(())
    }

    #[test]
    fn unconfigured_worker_rejects_yocto_before_start() -> Result<()> {
        let (outbox, mut rx) = mpsc::channel(4);
        let mut slots = Slots::new(1);
        let resources = resource_fixture();
        slots.assign(
            SessionSink {
                revision: YOCTO_PROTOCOL_REVISION,
                advertised_yocto: true,
                ..rev2(&outbox)
            },
            &resources,
            Mode::Accepting,
            AssignJob {
                yocto_task: Some(YoctoTask::default()),
                buildinfo: Vec::new(),
                ..assign(JOB, GENERATION, TOKEN)
            },
            unexpected_start,
        )?;
        assert_eq!(
            rx.try_recv()?.body,
            request(Outgoing::RejectJob(RejectJob {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id: GENERATION,
                reason: RejectReason::InvalidGrant.into(),
            })),
        );
        assert_eq!(rx.try_recv()?.body, ready(1, vector(2)));
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn dedicated_yocto_pool_requires_an_exclusive_yocto_task_and_negotiated_support() {
        let mut message = assign(JOB, GENERATION, TOKEN);
        let invalid = Err(RejectReason::InvalidGrant);
        message.buildinfo = b"<buildinfo/>".to_vec();
        assert_eq!(assignment_kind(&message, true, true), invalid);
        message.yocto_task = Some(YoctoTask::default());
        assert_eq!(assignment_kind(&message, true, true), invalid);
        message.buildinfo.clear();
        assert_eq!(assignment_kind(&message, true, false), invalid);
        assert_eq!(assignment_kind(&message, true, true), Ok((true, None)));
    }

    fn sample(lease_id: u64, unit: &str) -> slot::ProgressUpdate {
        slot::ProgressUpdate {
            slot: 0,
            body: JobProgress {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id,
                unit: unit.to_owned(),
                completed: 1,
                total: 2,
                sstate_hits: Some(7),
                sstate_queries: Some(10),
                ..Default::default()
            },
        }
    }

    #[test]
    fn progress_is_lossy_control_is_first_and_resume_fences_the_old_lease() -> Result<()> {
        let (outbox, control) = mpsc::channel(1);
        let (telemetry, progress) = mpsc::channel(1);
        let (reported, _) = mpsc::unbounded_channel();
        let mut requests = Requests {
            control,
            progress,
            reported,
        };
        let sink = SessionSink {
            revision: YOCTO_PROTOCOL_REVISION,
            advertised_yocto: true,
            telemetry: Some(&telemetry),
            ..rev2(&outbox)
        };
        let (mut slots, _) = fixture()?;
        slots.at(0, JOB, ATTEMPT).unwrap().yocto_sequence = Some(0);
        slots.progress(sink, sample(GENERATION, "first"));
        slots.progress(sink, sample(GENERATION, "dropped"));
        slots.send_heartbeat(&outbox, &resource_fixture())?;
        let cx = &mut TaskContext::from_waker(std::task::Waker::noop());
        assert_eq!(
            Pin::new(&mut requests).poll_next(cx),
            Poll::Ready(Some(request(Outgoing::Heartbeat(slots.heartbeat()))))
        );
        let expected = |generation, unit, sequence| {
            Poll::Ready(Some(request(Outgoing::JobProgress(JobProgress {
                sequence,
                ..sample(generation, unit).body
            }))))
        };
        assert_eq!(
            Pin::new(&mut requests).poll_next(cx),
            expected(GENERATION, "first", 1)
        );
        slots.progress(sink, sample(GENERATION, "second"));
        assert_eq!(
            Pin::new(&mut requests).poll_next(cx),
            expected(GENERATION, "second", 2)
        );

        slots.progress(sink, sample(GENERATION, "stale-queued"));
        slots.disconnected();
        assert!(requests.progress.try_recv()?.into_request().is_none());
        slots.progress(sink, sample(GENERATION, "while-disconnected"));
        assert!(requests.progress.try_recv().is_err());
        slots.renew(
            &resource_fixture(),
            renewed(GENERATION + 1, RENEWED),
            YOCTO_PROTOCOL_REVISION,
            None,
        )?;
        slots.progress(sink, sample(GENERATION, "stale-generation"));
        slots.progress(sink, sample(GENERATION + 1, "resumed"));
        assert_eq!(
            Pin::new(&mut requests).poll_next(cx),
            expected(GENERATION + 1, "resumed", 1)
        );

        slots.progress(sink, sample(GENERATION + 1, "backlogged"));
        slots.progress(sink, sample(GENERATION + 1, "dropped-again"));
        slots.finished(0, finished(true));
        slots.report(&outbox)?;
        assert_eq!(
            Pin::new(&mut requests).poll_next(cx),
            Poll::Ready(Some(request(Outgoing::JobFinished(finished(true)))))
        );
        Ok(())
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

        slots.renew(
            &resource_fixture(),
            renewed(GENERATION + 1, RENEWED),
            1,
            None,
        )?;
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
        let resources = resource_fixture();
        slots.renew(&resources, renewed(GENERATION, RENEWED), 1, None)?;
        assert_eq!(observed.cap.borrow().as_str(), RENEWED);

        slots.disconnected();
        slots.renew(
            &resources,
            renewed(GENERATION, TOKEN),
            RESOURCE_PROTOCOL_REVISION,
            None,
        )?;
        assert_eq!(*observed.lease.borrow(), None);
        assert_eq!(observed.cap.borrow().as_str(), RENEWED);

        slots.renew(
            &resources,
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
        slots.renew(
            &resource_fixture(),
            renewed(GENERATION + 1, RENEWED),
            1,
            None,
        )?;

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
            &resource_fixture(),
            renewed(GENERATION + 1, TOKEN),
            RESOURCE_PROTOCOL_REVISION,
            None,
        )?;
        assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
        assert!(observed.lease.borrow().is_none());
        Ok(())
    }

    #[test]
    fn pool_stop_during_disconnect_fences_before_hello_and_heartbeat() -> Result<()> {
        for hello_first in [false, true] {
            let (_state, worker, operator) = shared_pool_fixture()?;
            let (mut slots, observed) = fixture()?;
            slots.disconnected();
            operator.stop_rollout()?;

            if hello_first {
                let mut opening = slots.queue_hello(
                    &worker,
                    Hello {
                        slots: 1,
                        ..Hello::default()
                    },
                )?;
                let Some(Outgoing::Hello(hello)) = opening.requests.try_recv()?.body.message else {
                    bail!("reconnect did not queue Hello");
                };
                assert!(hello.resume.is_empty());
            } else {
                let (outbox, mut receive) = mpsc::channel(1);
                slots.send_heartbeat(&outbox, &worker)?;
                assert_eq!(
                    receive.try_recv()?.body,
                    request(Outgoing::Heartbeat(Heartbeat { slots: vec![] })),
                );
            }
            assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
            assert!(observed.lease.borrow().is_none());
            assert_eq!(slots.free(), 0, "teardown still occupies local capacity");
        }
        Ok(())
    }

    #[test]
    fn reconnect_without_recipe_check_capability_fences_only_disabled_job() -> Result<()> {
        for disabled in [false, true] {
            let (mut slots, observed) = fixture()?;
            slots.at(0, JOB, ATTEMPT).unwrap().disabled_checks = disabled;
            slots.disconnected();
            let mut opening = slots.queue_hello(
                &resource_fixture(),
                Hello {
                    slots: 1,
                    ..Hello::default()
                },
            )?;
            let Some(Outgoing::Hello(hello)) = opening.requests.try_recv()?.body.message else {
                bail!("expected Hello");
            };
            assert_eq!(hello.resume.is_empty(), disabled);
            assert_eq!(
                *observed.cancel.borrow(),
                if disabled {
                    CancelMode::Discard
                } else {
                    CancelMode::Unspecified
                }
            );
        }
        Ok(())
    }

    #[test]
    fn reconnect_without_yocto_check_capability_fences_only_v2() -> Result<()> {
        for (schema_version, checks, resumes) in
            [(1, false, true), (2, true, true), (2, false, false)]
        {
            let (mut slots, observed) = fixture()?;
            let mut task = crate::yocto::test_task();
            task.schema_version = schema_version;
            if schema_version == 2 {
                task.check_disabled_units.push("hello".into());
            }
            slots.at(0, JOB, ATTEMPT).unwrap().yocto_task = Some(Arc::new(task));
            slots.disconnected();
            let mut capabilities = vec![YOCTO_CAPABILITY.to_owned()];
            if checks {
                capabilities.push(crate::yocto::CHECK_CAPABILITY.to_owned());
            }
            let mut opening = slots.queue_hello(
                &resource_fixture(),
                Hello {
                    slots: 1,
                    protocol_revision: YOCTO_PROTOCOL_REVISION,
                    capabilities,
                    ..Hello::default()
                },
            )?;
            let Some(Outgoing::Hello(hello)) = opening.requests.try_recv()?.body.message else {
                bail!("expected Hello");
            };
            assert_eq!(hello.resume.is_empty(), !resumes);
            assert_eq!(
                *observed.cancel.borrow(),
                if resumes {
                    CancelMode::Unspecified
                } else {
                    CancelMode::Discard
                }
            );
        }
        Ok(())
    }

    #[test]
    fn failed_launch_reports_invalid_grant_without_start_or_finish() -> Result<()> {
        let (mut slots, _) = fixture()?;
        slots.at(0, JOB, ATTEMPT).unwrap().start = Start::Pending;
        let (outbox, mut rx) = mpsc::channel(4);
        assert!(slots.reject_start(0, JOB, ATTEMPT, RejectReason::InvalidGrant));
        assert!(!slots.report_starts(&outbox)?);
        slots.report(&outbox)?;
        assert_eq!(
            rx.try_recv()?.body,
            request(Outgoing::RejectJob(RejectJob {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id: GENERATION,
                reason: RejectReason::InvalidGrant.into(),
            }))
        );
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn pool_stop_and_resume_cannot_revive_disconnected_work_before_heartbeat() -> Result<()> {
        for duplicate in [false, true] {
            let (_state, worker, operator) = shared_pool_fixture()?;
            let (mut slots, observed) = fixture()?;
            slots.disconnected();
            operator.stop_rollout()?;
            operator.resume_rollout()?;

            let (outbox, _receive) = mpsc::channel(1);
            if duplicate {
                slots.assign(
                    rev2(&outbox),
                    &worker,
                    Mode::Accepting,
                    assign(JOB, GENERATION + 1, RENEWED),
                    unexpected_start,
                )?;
            } else {
                slots.renew(
                    &worker,
                    renewed(GENERATION + 1, RENEWED),
                    RESOURCE_PROTOCOL_REVISION,
                    None,
                )?;
            }
            assert_eq!(*observed.cancel.borrow(), CancelMode::Discard);
            assert!(observed.lease.borrow().is_none());
            assert_eq!(observed.cap.borrow().as_str(), TOKEN);
            assert!(slots.resume().is_empty());
        }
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
        slots.renew(
            &resource_fixture(),
            renewed(GENERATION + 1, RENEWED),
            1,
            None,
        )?;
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
        let (_state, resources, _operator) = shared_pool_fixture()?;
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
        let sink = rev2(&send);
        sink.withdraw_capacity()?;
        slots.finished(0, finished(true));
        slots.report(&send)?;

        assert_eq!(
            receive.try_recv()?.body,
            ready(0, ResourceVector::default())
        );
        let frame = receive.try_recv()?;
        assert_eq!(frame.body, request(Outgoing::JobFinished(finished(true))));
        assert!(slots.reported(
            frame.receipt.context("completion frame lacks receipt")?,
            None,
        )?);
        slots.advertise(sink, &resources, Mode::Draining)?;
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
        slots.renew(
            &resource_fixture(),
            renewed(GENERATION + 1, RENEWED),
            1,
            None,
        )?;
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
            slots.recover(0, persisted, vector(1), start, false, |_| handle)?;
            slots.expire(None, Instant::now());
            let (send, mut receive) = mpsc::channel(2);
            let sink = rev2(&send);
            assert_eq!(slots.resume()[0].lease_id, GENERATION);
            slots.renew(&resources, renewed(GENERATION, TOKEN), sink.revision, None)?;
            assert_eq!(*observed.lease.borrow(), None);
            assert!(!slots.report_starts(sink.outbox)?);
            slots.advertise(sink, &resources, Mode::Accepting)?;
            if start == Start::Pending {
                assert_eq!(receive.try_recv()?.body, ready(1, vector(2)));
            } else {
                assert!(receive.try_recv().is_err(), "start lease is unconfirmed");
            }

            slots.renew(
                &resources,
                renewed(GENERATION + 1, RENEWED),
                sink.revision,
                None,
            )?;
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

        slots.renew(
            &resources,
            renewed(GENERATION + 1, RENEWED),
            sink.revision,
            None,
        )?;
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

    #[test]
    fn drain_reason_preserves_spaces_but_rejects_control_sequences() {
        assert_eq!(
            printable_drain_reason("no\n new\u{1b}\u{202e} jobs"),
            "no new jobs"
        );
        assert_eq!(printable_drain_reason(&"r".repeat(81)), "r".repeat(80));
    }
}
