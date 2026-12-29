// SPDX-License-Identifier: GPL-2.0-or-later

//! Host-side supervision and verification. The driver never runs a recipe itself.

use std::{
    collections::HashMap,
    fs::{File as FsFile, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use md5::Md5;
use obsr_proto::builder::{
    PROTOCOL_MAJOR, PROTOCOL_MINOR, decode_frame, encode_frame, frame_body_len,
    v1::{
        BuildReport, Cancel, Envelope, FileEntry, FileRole, Manifest, Outcome, Phase, Sample,
        SampleKind, SampleProvenance, Start, StopReason, VerifiedAck, WindowAck, envelope::Body,
        window_ack,
    },
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::core::{
    TrustedProfile, ValidatedSpec, checked_chunk_end, optional_empty_pesign_handoff, validate,
    validate_manifest,
};

/// A host-owned cancellation latch, independent of the runner's control channel.
#[derive(Debug, Default)]
pub struct Cancellation(AtomicU8);

impl Cancellation {
    /// Latch the first cancellation or lease expiry. A finished run cannot be stopped.
    pub fn stop(&self, reason: StopReason) {
        if reason != StopReason::Unspecified {
            let _ = self
                .0
                .compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// The first stop reason, if the run has been stopped.
    pub fn reason(&self) -> Option<StopReason> {
        StopReason::try_from(i32::from(self.0.load(Ordering::Acquire)))
            .ok()
            .filter(|reason| *reason != StopReason::Unspecified)
    }

    pub(crate) fn seal(&self) -> bool {
        self.0
            .compare_exchange(0, u8::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Transport supplied by a trusted container or VM launcher.
///
/// The launcher must enforce the profile and validated budget outside the runner.
/// In particular, `reap` must stop the isolation boundary, not merely kill a client CLI.
pub trait Transport {
    /// Number of control frames already exchanged in each direction on this session.
    ///
    /// Log and file sequence numbers are independent and always start at one.
    fn control_prefix(&self) -> u64 {
        0
    }

    /// Observe the driver's first verified acceptance of Start.
    fn accepted(&mut self) {}

    /// Report expiry of the Start handshake, independently of the wall limit, as an error.
    fn start_timeout_is_error(&self) -> bool {
        false
    }

    /// Transmit a bounded control message without waiting on an output consumer.
    ///
    /// # Errors
    /// Returns an error if the message cannot reach the runner within the deadline.
    fn send(&mut self, envelope: Envelope, deadline: Instant) -> Result<()>;

    /// Receive a decoded message, or return `None` on a receive deadline.
    ///
    /// # Errors
    /// Rejects malformed frames and disconnections.
    fn receive(&mut self, deadline: Instant) -> Result<Option<Envelope>>;

    /// Destroy or confirm exit of the whole disposable isolation boundary.
    ///
    /// # Errors
    /// A cleanup failure prevents releasing the slot or returning a success.
    fn reap(self) -> Result<()>;
}

/// The trusted launcher could not confirm destruction of the isolation boundary.
#[derive(Debug, thiserror::Error)]
#[error("reap isolated build: {source}")]
pub struct ReapError {
    #[source]
    source: anyhow::Error,
}

impl ReapError {
    /// Record the underlying cleanup error without losing its context.
    #[must_use]
    pub const fn new(source: anyhow::Error) -> Self {
        Self { source }
    }

    /// Keep the original failure available for classification even when cleanup fails.
    pub(crate) fn after<T>(result: Result<T>, cleanup: Result<()>) -> Result<T> {
        match cleanup {
            Ok(()) => result,
            Err(error) => {
                let reap = Self::new(error);
                match result {
                    Ok(_) => Err(reap.into()),
                    Err(original) => Err(original.context(reap)),
                }
            }
        }
    }
}

/// A verified report and its ephemeral output directory, with no publication authority.
#[derive(Debug)]
pub struct RunResult {
    /// Terminal report from the runner or locally confirmed stop.
    pub report: BuildReport,
    /// Files exist only for verified success and are removed when this is dropped.
    pub artifacts: Option<TempDir>,
}

/// Host-owned inputs for one isolated run, separate from runner transport.
#[derive(Debug)]
pub struct RunRequest<'a> {
    /// Expected run identifier, bound to the private Start message.
    pub run_id: &'a str,
    /// Exact serialized candidate specification and its SHA-256.
    pub start: Start,
    /// Read-only, immutable object file supplied by the caller.
    pub objects: &'a FsFile,
    /// Trusted profile selected by the caller.
    pub profile: &'a TrustedProfile,
    /// Private directory in which verified output will be staged.
    pub staging: &'a Path,
    /// Host-owned stop signal, unique to this execution.
    pub cancellation: &'a Cancellation,
}

/// Validate inputs, then supervise a trusted one-shot launcher and verify its output.
///
/// The caller retains only read access to `objects` and must keep its contents immutable
/// for the run. `staging` must be a trusted directory inaccessible to the runner.
/// `events` receives phase, resource and log events, and must not block.
///
/// # Errors
/// Rejects invalid inputs, malformed protocol, unverified results or failed cleanup.
pub fn execute<T: Transport>(
    request: RunRequest<'_>,
    launch: impl FnOnce(&FsFile, &ValidatedSpec) -> Result<T>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    execute_plan(request, launch, events, RunPlan::Service)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunPlan {
    Service,
    #[cfg(target_os = "linux")]
    Install,
    #[cfg(target_os = "linux")]
    BuildOnRoot,
}

impl RunPlan {
    #[cfg(target_os = "linux")]
    const fn installs_only(self) -> bool {
        matches!(self, Self::Install)
    }

    #[cfg(not(target_os = "linux"))]
    const fn installs_only(self) -> bool {
        false
    }

    const fn next_phase(self, previous: i32) -> i32 {
        #[cfg(target_os = "linux")]
        if matches!(self, Self::BuildOnRoot) && previous == Phase::Prepare as i32 {
            return Phase::Build as i32;
        }
        previous + 1
    }
}

pub(crate) fn execute_plan<T: Transport>(
    request: RunRequest<'_>,
    launch: impl FnOnce(&FsFile, &ValidatedSpec) -> Result<T>,
    events: impl FnMut(&Body),
    plan: RunPlan,
) -> Result<RunResult> {
    execute_with_clock(request, launch, events, plan, &Instant::now)
}

fn execute_with_clock<T: Transport>(
    request: RunRequest<'_>,
    launch: impl FnOnce(&FsFile, &ValidatedSpec) -> Result<T>,
    mut events: impl FnMut(&Body),
    plan: RunPlan,
    now: &dyn Fn() -> Instant,
) -> Result<RunResult> {
    let RunRequest {
        run_id,
        start,
        objects,
        profile,
        staging,
        cancellation,
    } = request;
    let meta = objects.metadata()?;
    ensure!(
        meta.is_file(),
        "object table must be an immutable regular file"
    );
    #[cfg(target_os = "linux")]
    let verify = if plan.installs_only() {
        crate::core::validate_install_start
    } else {
        validate
    };
    #[cfg(not(target_os = "linux"))]
    let verify = validate;
    let spec = verify(&start, run_id, profile, meta.len())?;
    if let Some(reason) = cancellation.reason() {
        return Ok(stopped(reason));
    }
    let started = now();
    let mut transport = match launch(objects, &spec) {
        Ok(transport) => transport,
        Err(error) if !error.is::<ReapError>() => {
            return cancellation
                .reason()
                .map_or(Err(error), |reason| Ok(stopped(reason)));
        }
        Err(error) => return Err(error),
    };
    let result = supervise(
        &mut transport,
        start,
        &spec,
        (staging, plan),
        cancellation,
        (started, now),
        &mut events,
    );
    let result = ReapError::after(result, transport.reap());
    if result.as_ref().is_err_and(|error| error.is::<ReapError>()) {
        return result;
    }
    if let Some(reason) = cancellation.reason() {
        return Ok(stopped(reason));
    }
    let result = result?;
    if cancellation.seal() {
        Ok(result)
    } else {
        cancellation
            .reason()
            .map(stopped)
            .context("cancellation latch has already been used")
    }
}

fn supervise(
    transport: &mut impl Transport,
    start: Start,
    spec: &ValidatedSpec,
    (staging, plan): (&Path, RunPlan),
    cancellation: &Cancellation,
    (started, now): (Instant, &dyn Fn() -> Instant),
    events: &mut impl FnMut(&Body),
) -> Result<RunResult> {
    let run_id = &spec.spec().run_id;
    let prefix = transport.control_prefix();
    let mut control = Control {
        transport,
        run_id,
        seq: prefix,
        cancel_sent: false,
        now,
    };
    let result = receive_run(
        &mut control,
        start,
        spec,
        (staging, plan),
        cancellation,
        started,
        events,
    );
    if !control.cancel_sent
        && let Some(reason) = cancellation.reason().or_else(|| {
            result.as_ref().err().map(|error| {
                if error.is::<StartTimeout>() {
                    StopReason::Timeout
                } else {
                    StopReason::Canceled
                }
            })
        })
    {
        // Never wait for a guest terminal report after closing the local result gate.
        // The launcher still has to confirm destruction, regardless of this send.
        let _ = control.cancel(reason);
    }
    result
}

fn receive_run(
    control: &mut Control<'_, impl Transport>,
    start: Start,
    spec: &ValidatedSpec,
    (staging, plan): (&Path, RunPlan),
    cancellation: &Cancellation,
    started: Instant,
    events: &mut impl FnMut(&Body),
) -> Result<RunResult> {
    let limits = spec.spec().limits.as_ref().context("missing limits")?;
    let mut deadlines = Deadlines {
        handshake: after(started, limits.handshake_timeout_ms)?,
        wall: after(started, limits.wall_timeout_ms)?,
        heartbeat: None,
        idle: None,
        start_timeout_is_error: control.transport.start_timeout_is_error(),
    };
    let digest: [u8; 32] = start.spec_sha256.as_slice().try_into()?;
    let mut receive = Receive {
        control: control.seq,
        ..Receive::default()
    };
    if let Some(reason) = deadlines.stop((control.now)(), cancellation)? {
        return Ok(stopped(reason));
    }
    if let Err(error) = control.send(Body::Start(start), deadlines.next()) {
        return match deadlines.stop((control.now)(), cancellation)? {
            Some(reason) => Ok(stopped(reason)),
            None => Err(error),
        };
    }
    loop {
        let now = (control.now)();
        if let Some(reason) = deadlines.stop(now, cancellation)? {
            if reason == StopReason::Canceled && receive.accepted {
                stopped_sample(control, &mut receive, None, deadlines.wall, events);
            }
            return Ok(stopped(reason));
        }
        let message = control
            .transport
            .receive(deadlines.next().min(now + Duration::from_millis(25)));
        let now = (control.now)();
        if let Some(reason) = deadlines.stop(now, cancellation)? {
            if reason == StopReason::Canceled
                && receive.accepted
                && let Ok(frame) = message
            {
                stopped_sample(control, &mut receive, frame, deadlines.wall, events);
            }
            return Ok(stopped(reason));
        }
        let Some(message) = message? else {
            continue;
        };
        ensure!(
            message.run_id == control.run_id
                && message.major == PROTOCOL_MAJOR
                && message.minor == PROTOCOL_MINOR,
            "message does not belong to this runner session"
        );
        let body = message.body.context("empty runner frame")?;
        receive.sequence(&body, message.seq)?;
        if let Body::Accepted(value) = &body {
            ensure!(
                value.spec_sha256.as_slice() == digest,
                "acceptance with a different digest"
            );
            // A repeated acceptance only restates the original Start decision.
            // It grants no credit and is not evidence of new liveness or progress.
            if receive.accepted {
                continue;
            }
        }
        if !matches!(body, Body::File(_) | Body::Log(_)) {
            deadlines.heartbeat = Some(after(now, limits.heartbeat_timeout_ms)?);
        }
        match body {
            Body::Accepted(_) => {
                receive.accepted = true;
                control.transport.accepted();
                deadlines.idle = Some(after(now, limits.log_idle_timeout_ms)?);
                // Across independent sockets, authorizing logs before acceptance
                // would let a legitimate log overtake that control message.
                control.grant(
                    window_ack::Stream::Log(window_ack::LogStream {}),
                    limits.max_log_bytes,
                    deadlines.next(),
                )?;
            }
            _ if !receive.accepted => anyhow::bail!("runner event before acceptance"),
            Body::Manifest(manifest) => {
                ensure!(
                    !plan.installs_only()
                        && receive.phase == Some(Phase::Collect)
                        && receive.stage.is_none(),
                    "unexpected output manifest"
                );
                validate_manifest(&manifest, limits.max_output_bytes, limits.max_output_files)?;
                let stage = Stage::new(staging, manifest, message.seq, spec.pesign_handoff())?;
                for entry in stage
                    .manifest
                    .files
                    .iter()
                    .filter(|entry| entry.size_bytes > 0)
                {
                    control.grant(
                        window_ack::Stream::FileId(entry.id),
                        entry.size_bytes,
                        deadlines.next(),
                    )?;
                }
                receive.stage = Some(stage);
            }
            Body::File(chunk) => {
                ensure!(
                    receive.phase == Some(Phase::Collect),
                    "file outside collect"
                );
                let stage = receive.stage.as_mut().context("file before manifest")?;
                stage.write(chunk)?;
                if stage.files.is_empty() {
                    control.send(
                        Body::VerifiedAck(VerifiedAck {
                            manifest_seq: stage.seq,
                        }),
                        deadlines.next(),
                    )?;
                }
            }
            Body::Finished(value) => {
                let report = value.report.context("missing terminal report")?;
                let outcome = Outcome::try_from(report.outcome)?;
                ensure!(outcome != Outcome::Unspecified, "missing terminal outcome");
                ensure!(
                    report.observations.iter().all(valid_guest_sample),
                    "invalid guest observation in terminal report"
                );
                if let Some(stage) = report.failure_stage {
                    ensure!(
                        outcome != Outcome::Success
                            && receive.phase.is_some_and(|phase| phase as i32 == stage),
                        "terminal failure stage does not match the active phase"
                    );
                }
                ensure!(
                    report.unmet_dynamic_requirements.is_empty()
                        || (outcome == Outcome::RecipeFailure
                            && report.failure_stage == Some(Phase::Build as i32)
                            && report.unmet_dynamic_requirements.iter().all(|requirement| {
                                !requirement.trim().is_empty()
                                    && !requirement.chars().any(char::is_control)
                            })),
                    "invalid dynamic build requirements in terminal report"
                );
                let artifacts = if outcome == Outcome::Success && plan.installs_only() {
                    ensure!(
                        report.manifest.is_none()
                            && receive.phase.is_none()
                            && receive.ended == Phase::Install as i32,
                        "success without completed clean installation"
                    );
                    None
                } else if outcome == Outcome::Success {
                    let stage = receive.stage.context("success without output manifest")?;
                    ensure!(
                        stage.files.is_empty()
                            && report.manifest.as_ref() == Some(&stage.manifest)
                            && receive.phase.is_none()
                            && receive.ended == Phase::Finish as i32,
                        "success without complete verified output"
                    );
                    Some(stage.dir)
                } else {
                    ensure!(
                        report.manifest.is_none(),
                        "failed report contains a manifest"
                    );
                    None
                };
                if let Some(reason) = deadlines.stop((control.now)(), cancellation)? {
                    return Ok(stopped(reason));
                }
                return Ok(RunResult { report, artifacts });
            }
            Body::Log(ref log) => {
                let end = data_end(
                    receive.log_offset,
                    log.offset,
                    log.data.len(),
                    limits.max_log_bytes,
                )
                .context("invalid log range")?;
                receive.log_offset = end;
                // Once the hard cap is reached, no more log progress can be
                // observed. The independent heartbeat and wall limits still apply.
                deadlines.idle = if end == limits.max_log_bytes {
                    None
                } else {
                    Some(after(now, limits.log_idle_timeout_ms)?)
                };
                events(&body);
            }
            Body::PhaseStarted(ref value) => {
                ensure!(
                    receive.phase.is_none()
                        && value.phase == plan.next_phase(receive.ended)
                        && (!plan.installs_only() || value.phase <= Phase::Install as i32),
                    "out-of-order phase start"
                );
                receive.phase = Some(Phase::try_from(value.phase)?);
                events(&body);
            }
            Body::PhaseEnded(ref value) => {
                ensure!(
                    receive
                        .phase
                        .is_some_and(|phase| phase as i32 == value.phase),
                    "out-of-order phase end"
                );
                if receive.phase == Some(Phase::Collect) {
                    ensure!(
                        receive
                            .stage
                            .as_ref()
                            .is_some_and(|stage| stage.files.is_empty()),
                        "collect ended before output verification"
                    );
                }
                receive.phase = None;
                receive.ended = value.phase;
                events(&body);
            }
            Body::Stopping(ref message) => {
                let reason = StopReason::try_from(message.reason)?;
                ensure!(
                    reason != StopReason::Unspecified,
                    "missing runner stop reason"
                );
                cancellation.stop(reason);
                events(&body);
                // Never consume a late Finished, even after acknowledging all files.
                return Ok(stopped(reason));
            }
            Body::Sample(ref sample) => {
                ensure!(
                    valid_guest_sample(sample)
                        && (sample.phase.is_none()
                            || sample.phase == receive.phase.map(|phase| phase as i32)),
                    "invalid guest sample or sample phase"
                );
                events(&body);
            }
            Body::Heartbeat(_) => events(&body),
            _ => anyhow::bail!("unexpected runner control message"),
        }
    }
}

fn stopped_sample(
    control: &mut Control<'_, impl Transport>,
    receive: &mut Receive,
    mut pending: Option<Envelope>,
    wall: Instant,
    events: &mut impl FnMut(&Body),
) {
    if control.cancel(StopReason::Canceled).is_err() {
        return;
    }
    // Publication was already closed. Give PID 1 a bounded chance to report
    // the last measurement, without crediting or staging any more data.
    let deadline = wall.min((control.now)() + Duration::from_secs(1));
    while (control.now)() < deadline {
        let frame = match pending.take() {
            Some(frame) => frame,
            None => match control.transport.receive(deadline) {
                Ok(Some(frame)) => frame,
                _ => break,
            },
        };
        if frame.run_id != control.run_id
            || frame.major != PROTOCOL_MAJOR
            || frame.minor != PROTOCOL_MINOR
        {
            break;
        }
        let Some(body) = frame.body else { break };
        if receive.sequence(&body, frame.seq).is_err() {
            break;
        }
        match &body {
            Body::Sample(sample)
                if sample.kind == SampleKind::Final as i32
                    && valid_guest_sample(sample)
                    && sample.phase.is_none_or(|phase| {
                        receive.phase.is_some_and(|current| current as i32 == phase)
                    }) =>
            {
                events(&body);
                break;
            }
            Body::Stopping(_) | Body::Finished(_) => break,
            _ => {}
        }
    }
}

fn valid_guest_sample(sample: &Sample) -> bool {
    sample.provenance == SampleProvenance::Guest as i32
        && SampleKind::try_from(sample.kind).is_ok_and(|kind| kind != SampleKind::Unspecified)
        && sample.phase.is_none_or(|phase| {
            Phase::try_from(phase).is_ok_and(|phase| phase != Phase::Unspecified)
        })
}

fn after(now: Instant, millis: u64) -> Result<Instant> {
    now.checked_add(Duration::from_millis(millis))
        .context("invalid builder timeout")
}

struct Deadlines {
    handshake: Instant,
    wall: Instant,
    heartbeat: Option<Instant>,
    idle: Option<Instant>,
    start_timeout_is_error: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("runner did not accept Start before the handshake deadline")]
struct StartTimeout;

impl Deadlines {
    fn next(&self) -> Instant {
        let deadline = self.wall.min(self.heartbeat.unwrap_or(self.handshake));
        self.idle.map_or(deadline, |idle| deadline.min(idle))
    }

    fn stop(&self, now: Instant, cancellation: &Cancellation) -> Result<Option<StopReason>> {
        if let Some(reason) = cancellation.reason() {
            return Ok(Some(reason));
        }
        if now < self.next() {
            return Ok(None);
        }
        if self.start_timeout_is_error && self.heartbeat.is_none() && self.handshake <= self.wall {
            // Do not latch this protocol failure as a run timeout: an external
            // stop can still win while the driver tears down the boundary.
            return Err(StartTimeout.into());
        }
        cancellation.stop(StopReason::Timeout);
        Ok(cancellation.reason())
    }
}

struct Control<'a, T> {
    transport: &'a mut T,
    run_id: &'a str,
    seq: u64,
    cancel_sent: bool,
    now: &'a dyn Fn() -> Instant,
}

impl<T: Transport> Control<'_, T> {
    fn cancel(&mut self, reason: StopReason) -> Result<()> {
        self.cancel_sent = true;
        self.send(
            Body::Cancel(Cancel {
                reason: reason.into(),
            }),
            (self.now)() + Duration::from_millis(100),
        )
    }

    fn send(&mut self, body: Body, deadline: Instant) -> Result<()> {
        self.seq = self
            .seq
            .checked_add(1)
            .context("control sequence exhausted")?;
        self.transport
            .send(envelope(self.run_id, self.seq, body), deadline)
    }

    fn grant(
        &mut self,
        stream: window_ack::Stream,
        window_bytes: u64,
        deadline: Instant,
    ) -> Result<()> {
        self.send(
            Body::WindowAck(WindowAck {
                next_offset: 0,
                window_bytes,
                stream: Some(stream),
            }),
            deadline,
        )
    }
}

fn data_end(next: u64, offset: u64, len: usize, limit: u64) -> Option<u64> {
    if len == 0 {
        return None;
    }
    checked_chunk_end(next, offset, len, limit)
}

#[cfg(kani)]
#[kani::proof]
fn received_data_is_nonempty_and_within_the_granted_prefix() {
    let (next, offset, len, limit): (u64, u64, u32, u64) = kani::any();
    let widened = u128::from(offset) + u128::from(len);
    let expected = next == offset
        && len != 0
        && len as usize <= obsr_proto::builder::MAX_CHUNK_BYTES
        && widened <= u128::from(limit);
    assert_eq!(
        data_end(next, offset, len as usize, limit),
        expected.then_some(widened as u64)
    );
}

#[derive(Default)]
struct Receive {
    accepted: bool,
    control: u64,
    log: u64,
    file: u64,
    log_offset: u64,
    phase: Option<Phase>,
    ended: i32,
    stage: Option<Stage>,
}

impl Receive {
    fn sequence(&mut self, body: &Body, received: u64) -> Result<()> {
        let seq = match body {
            Body::Log(_) => &mut self.log,
            Body::File(_) => &mut self.file,
            _ => &mut self.control,
        };
        ensure!(
            seq.checked_add(1) == Some(received),
            "invalid stream sequence"
        );
        *seq = received;
        Ok(())
    }
}

struct Stage {
    dir: TempDir,
    manifest: Manifest,
    files: HashMap<u64, (usize, PendingFile)>,
    seq: u64,
}

#[derive(Default)]
struct PendingFile {
    offset: u64,
    sha: Sha256,
    md5: Md5,
}

impl PendingFile {
    fn verify(self, entry: &FileEntry) -> Result<()> {
        ensure!(
            self.sha.finalize().as_slice() == entry.sha256
                && self.md5.finalize().as_slice() == entry.md5,
            "output digest mismatch"
        );
        Ok(())
    }
}

impl Stage {
    fn new(parent: &Path, manifest: Manifest, seq: u64, pesign_handoff: bool) -> Result<Self> {
        let dir = tempfile::tempdir_in(parent)?;
        let mut files = HashMap::with_capacity(manifest.files.len());
        for (index, entry) in manifest.files.iter().enumerate() {
            let pending = PendingFile::default();
            if entry.size_bytes == 0 {
                ensure!(
                    pesign_handoff
                        && entry.role() == FileRole::Auxiliary
                        && optional_empty_pesign_handoff(&entry.relative_name),
                    "empty output artifact: {}",
                    entry.relative_name,
                );
                pending.verify(entry)?;
            } else {
                files.insert(entry.id, (index, pending));
            }
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.path().join(&entry.relative_name))?;
        }
        Ok(Self {
            dir,
            manifest,
            files,
            seq,
        })
    }

    fn write(&mut self, chunk: obsr_proto::builder::v1::File) -> Result<()> {
        let (index, pending) = self
            .files
            .get_mut(&chunk.id)
            .context("unknown or closed file")?;
        let entry = &self.manifest.files[*index];
        let end = data_end(
            pending.offset,
            chunk.offset,
            chunk.data.len(),
            entry.size_bytes,
        )
        .context("invalid output file range")?;
        OpenOptions::new()
            .append(true)
            .open(self.dir.path().join(&entry.relative_name))?
            .write_all(&chunk.data)?;
        pending.offset = end;
        pending.sha.update(&chunk.data);
        pending.md5.update(&chunk.data);
        if end == entry.size_bytes {
            let (_, pending) = self
                .files
                .remove(&chunk.id)
                .context("file already verified")?;
            pending.verify(entry)?;
        }
        Ok(())
    }
}

pub(crate) fn stopped(reason: StopReason) -> RunResult {
    RunResult {
        report: BuildReport {
            outcome: if reason == StopReason::Timeout {
                Outcome::Timeout
            } else {
                Outcome::Canceled
            } as i32,
            ..BuildReport::default()
        },
        artifacts: None,
    }
}

pub(crate) fn envelope(run_id: &str, seq: u64, body: Body) -> Envelope {
    Envelope {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
        run_id: run_id.into(),
        seq,
        body: Some(body),
    }
}

/// Read one size-bounded private frame from a stream.
///
/// # Errors
/// Rejects truncated, oversized or structurally invalid frames.
pub fn read_frame(input: &mut impl Read) -> Result<Envelope> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let len = frame_body_len(&prefix)?;
    let mut frame = vec![0; prefix.len() + len];
    frame[..prefix.len()].copy_from_slice(&prefix);
    input.read_exact(&mut frame[prefix.len()..])?;
    Ok(decode_frame(&frame)?.0)
}

/// Encode and flush one private frame, reusing caller-provided scratch space.
///
/// # Errors
/// Rejects invalid envelopes and propagates any write error.
pub fn write_frame(
    output: &mut impl Write,
    scratch: &mut Vec<u8>,
    message: &Envelope,
) -> Result<()> {
    scratch.clear();
    encode_frame(message, scratch)?;
    output.write_all(scratch)?;
    output.flush().map_err(io::Error::into)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
        time::{Duration, Instant},
    };

    use anyhow::{Context as _, Result};
    use md5::Md5;
    use obsr_proto::builder::v1::{self, File, FileEntry, FileRole, Manifest, StopReason};
    use prost::Message;
    use sha2::{Digest, Sha256};

    use super::{
        Body, Cancellation, Deadlines, ReapError, RunPlan, RunRequest, RunResult, Stage,
        StartTimeout, Transport, envelope, execute_with_clock, window_ack,
    };
    use crate::core::{
        PESIGN_HANDOFF_FEATURE, TrustedProfile,
        tests::{RUN, pesign_repackage_spec, profile, project_material_spec, spec, start},
    };

    const ARTIFACT_DATA: &[u8] = b"rpm fixture";

    #[derive(Default)]
    struct Trace {
        start_sent: Cell<bool>,
        verified: Cell<Option<u64>>,
        file_windows: RefCell<Vec<(u64, u64)>>,
        sent: RefCell<Vec<u64>>,
        reaped: Cell<bool>,
        cancel: Cell<Option<StopReason>>,
        logs: Cell<usize>,
        acceptances: Cell<usize>,
        prefix: u64,
        start_timeout_is_error: bool,
        reap_failure: bool,
        stop_on_reap: Option<StopReason>,
        lease_on_finish: bool,
        disconnect: bool,
    }

    struct Replay<'a> {
        trace: &'a Trace,
        queue: VecDeque<(Duration, v1::Envelope)>,
        started: Instant,
        clock: &'a Cell<Instant>,
        cancellation: &'a Cancellation,
    }

    impl Transport for Replay<'_> {
        fn control_prefix(&self) -> u64 {
            self.trace.prefix
        }

        fn start_timeout_is_error(&self) -> bool {
            self.trace.start_timeout_is_error
        }

        fn send(&mut self, message: v1::Envelope, _: Instant) -> Result<()> {
            self.trace.sent.borrow_mut().push(message.seq);
            match message.body {
                Some(Body::Start(_)) => self.trace.start_sent.set(true),
                Some(Body::VerifiedAck(ack)) => self.trace.verified.set(Some(ack.manifest_seq)),
                Some(Body::WindowAck(ack)) => {
                    if let Some(window_ack::Stream::FileId(id)) = ack.stream {
                        self.trace
                            .file_windows
                            .borrow_mut()
                            .push((id, ack.window_bytes));
                    }
                }
                Some(Body::Cancel(cancel)) => self.trace.cancel.set(Some(cancel.reason())),
                _ => {}
            }
            Ok(())
        }

        fn receive(&mut self, deadline: Instant) -> Result<Option<v1::Envelope>> {
            if let Some((delay, _)) = self.queue.front()
                && self.started + *delay <= deadline
                && let Some((delay, message)) = self.queue.pop_front()
            {
                self.clock.set(self.clock.get().max(self.started + delay));
                if self.trace.lease_on_finish && matches!(message.body, Some(Body::Finished(_))) {
                    self.cancellation.stop(StopReason::LeaseExpired);
                }
                if matches!(message.body, Some(Body::Accepted(_))) {
                    self.trace.acceptances.set(self.trace.acceptances.get() + 1);
                }
                return Ok(Some(message));
            }
            if self.trace.disconnect && self.queue.is_empty() {
                anyhow::bail!("runner disconnected");
            }
            self.clock.set(deadline);
            Ok(None)
        }

        fn reap(self) -> Result<()> {
            self.trace.reaped.set(true);
            if let Some(reason) = self.trace.stop_on_reap {
                self.cancellation.stop(reason);
            }
            anyhow::ensure!(!self.trace.reap_failure, "boundary still present");
            Ok(())
        }
    }

    struct RunFrames {
        control: u64,
        log: u64,
        file: u64,
        frames: VecDeque<(Duration, v1::Envelope)>,
        delay: Duration,
    }

    impl RunFrames {
        fn new(digest: Vec<u8>, prefix: u64) -> Self {
            let mut run = Self {
                control: prefix,
                log: 0,
                file: 0,
                frames: VecDeque::new(),
                delay: Duration::ZERO,
            };
            run.push(Body::Accepted(v1::Accepted {
                spec_sha256: digest,
            }));
            run
        }

        fn push(&mut self, body: Body) {
            let sequence = match body {
                Body::File(_) => &mut self.file,
                Body::Log(_) => &mut self.log,
                _ => &mut self.control,
            };
            *sequence += 1;
            self.frames
                .push_back((self.delay, envelope(RUN, *sequence, body)));
        }

        fn repeat_acceptance(&mut self) {
            let body = self.frames[0].1.body.clone().expect("first acceptance");
            self.push(body);
        }

        fn begin(&mut self, phase: v1::Phase) {
            self.push(Body::PhaseStarted(v1::PhaseStarted {
                phase: phase.into(),
            }));
        }

        fn end(&mut self, phase: v1::Phase) {
            self.push(Body::PhaseEnded(v1::PhaseEnded {
                phase: phase.into(),
                tool_status: None,
            }));
        }

        fn artifacts(&mut self) -> Manifest {
            let manifest = manifest(ARTIFACT_DATA);
            self.stream_artifacts(&manifest);
            manifest
        }

        fn stream_artifacts(&mut self, manifest: &Manifest) {
            use v1::Phase::{Build, Check, Collect, Install};
            for phase in [Install, Build, Check] {
                self.begin(phase);
                self.end(phase);
            }
            self.begin(Collect);
            self.push(Body::Manifest(manifest.clone()));
            self.push(Body::File(File {
                id: 1,
                offset: 0,
                data: ARTIFACT_DATA.to_vec(),
            }));
        }

        fn success(&mut self, manifest: Manifest) {
            self.end(v1::Phase::Collect);
            self.begin(v1::Phase::Finish);
            self.end(v1::Phase::Finish);
            self.push(Body::Finished(v1::Finished {
                report: Some(v1::BuildReport {
                    outcome: v1::Outcome::Success.into(),
                    manifest: Some(manifest),
                    ..Default::default()
                }),
            }));
        }
    }

    fn execute_replay(
        staging: &std::path::Path,
        trace: &Trace,
        frames: impl FnOnce(&mut RunFrames),
    ) -> Result<RunResult> {
        execute_replay_with_spec(staging, trace, (spec(), profile()), frames)
    }

    fn execute_replay_with_spec(
        staging: &std::path::Path,
        trace: &Trace,
        (mut candidate, profile): (v1::BuildSpec, TrustedProfile),
        frames: impl FnOnce(&mut RunFrames),
    ) -> Result<RunResult> {
        let limits = candidate.limits.as_mut().context("missing test limits")?;
        limits.handshake_timeout_ms = 1_000;
        limits.heartbeat_timeout_ms = 350;
        limits.log_idle_timeout_ms = 500;
        limits.wall_timeout_ms = 2_000;
        let object_count = candidate
            .inputs
            .as_ref()
            .context("missing test inputs")?
            .objects
            .len();
        let start = start(candidate.encode_to_vec());
        let mut run = RunFrames::new(start.spec_sha256.clone(), trace.prefix);
        run.begin(v1::Phase::Prepare);
        run.end(v1::Phase::Prepare);
        run.begin(v1::Phase::Bootstrap);
        frames(&mut run);
        let objects = tempfile::tempfile()?;
        objects.set_len(u64::try_from(object_count)?)?;
        let cancellation = Cancellation::default();
        let started = Instant::now();
        let clock = Cell::new(started);
        execute_with_clock(
            RunRequest {
                run_id: RUN,
                start,
                objects: &objects,
                profile: &profile,
                staging,
                cancellation: &cancellation,
            },
            |_, _| {
                Ok(Replay {
                    trace,
                    queue: run.frames,
                    started,
                    clock: &clock,
                    cancellation: &cancellation,
                })
            },
            |event| {
                if let Body::Log(log) = event {
                    trace.logs.set(trace.logs.get() + log.data.len());
                }
            },
            RunPlan::Service,
            &|| clock.get(),
        )
    }

    #[test]
    fn stopping_after_verified_ack_discards_artifacts_despite_late_success() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace::default();
        let result = execute_replay(staging.path(), &trace, |run| {
            run.end(v1::Phase::Bootstrap);
            let manifest = run.artifacts();
            run.push(Body::Stopping(v1::Stopping {
                reason: StopReason::Timeout.into(),
            }));
            run.success(manifest);
        })?;
        assert!(trace.verified.get().is_some());
        assert!(trace.reaped.get());
        assert_eq!(result.report.outcome(), v1::Outcome::Timeout);
        assert!(result.artifacts.is_none());
        assert_eq!(staging.path().read_dir()?.count(), 0);
        Ok(())
    }

    #[test]
    fn slow_bootstrap_with_heartbeats_can_complete() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace::default();
        let result = execute_replay(staging.path(), &trace, |run| {
            for ms in [100, 200, 300, 400] {
                run.delay = Duration::from_millis(ms);
                run.push(Body::Heartbeat(v1::Heartbeat {}));
            }
            run.end(v1::Phase::Bootstrap);
            let manifest = run.artifacts();
            run.success(manifest);
        })?;
        assert_eq!(result.report.outcome(), v1::Outcome::Success);
        assert!(result.artifacts.is_some());
        assert_eq!(trace.cancel.get(), None);
        assert!(trace.reaped.get());
        Ok(())
    }

    #[test]
    fn heartbeats_do_not_extend_the_log_idle_deadline() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for (finish_at, outcome, cancel) in [
            (499, v1::Outcome::Success, None),
            (500, v1::Outcome::Timeout, Some(StopReason::Timeout)),
        ] {
            let trace = Trace::default();
            let result = execute_replay(staging.path(), &trace, |run| {
                for ms in [100, 200, 300, 400] {
                    run.delay = Duration::from_millis(ms);
                    run.push(Body::Heartbeat(v1::Heartbeat {}));
                }
                run.delay = Duration::from_millis(finish_at);
                run.end(v1::Phase::Bootstrap);
                let manifest = run.artifacts();
                run.success(manifest);
            })?;
            assert_eq!(result.report.outcome(), outcome);
            assert_eq!(result.artifacts.is_some(), outcome == v1::Outcome::Success);
            assert_eq!(trace.cancel.get(), cancel);
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn silent_bootstrap_times_out_and_reaps() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for start_timeout_is_error in [false, true] {
            let trace = Trace {
                start_timeout_is_error,
                ..Trace::default()
            };
            let result = execute_replay(staging.path(), &trace, |_| {})?;
            assert_eq!(result.report.outcome(), v1::Outcome::Timeout);
            assert!(result.artifacts.is_none());
            assert_eq!(trace.cancel.get(), Some(StopReason::Timeout));
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn silent_start_is_a_handshake_error_only_when_requested_by_transport() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for start_timeout_is_error in [false, true] {
            let trace = Trace {
                start_timeout_is_error,
                ..Trace::default()
            };
            let result = execute_replay(staging.path(), &trace, |run| run.frames.clear());
            if start_timeout_is_error {
                let error = result.expect_err("silent Start must fail the handshake");
                assert!(error.is::<StartTimeout>());
            } else {
                assert_eq!(result?.report.outcome(), v1::Outcome::Timeout);
            }
            assert!(trace.start_sent.get());
            assert_eq!(trace.cancel.get(), Some(StopReason::Timeout));
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn external_stop_during_start_timeout_cleanup_takes_priority() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for reason in [StopReason::Canceled, StopReason::LeaseExpired] {
            let trace = Trace {
                start_timeout_is_error: true,
                stop_on_reap: Some(reason),
                ..Trace::default()
            };
            let result = execute_replay(staging.path(), &trace, |run| run.frames.clear())?;
            assert_eq!(result.report.outcome(), v1::Outcome::Canceled);
            assert_eq!(trace.cancel.get(), Some(StopReason::Timeout));
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn vm_control_continues_the_handshake_without_shifting_data_streams() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace {
            prefix: 1,
            ..Trace::default()
        };
        let mut manifest_seq = 0;
        let result = execute_replay(staging.path(), &trace, |run| {
            run.push(Body::Log(v1::Log {
                offset: 0,
                data: vec![1],
            }));
            run.end(v1::Phase::Bootstrap);
            let manifest = run.artifacts();
            manifest_seq = run.control;
            run.success(manifest);
        })?;
        let artifacts = result.artifacts.context("expected verified artifacts")?;
        assert_eq!(
            std::fs::read(artifacts.path().join("patch.rpm"))?,
            b"rpm fixture"
        );
        assert_eq!(*trace.sent.borrow(), [2, 3, 4, 5]);
        assert_eq!(trace.verified.get(), Some(manifest_seq));
        assert_eq!(trace.logs.get(), 1);
        Ok(())
    }

    #[test]
    fn repeated_acceptance_does_not_restart_the_run_or_grant_more_credit() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace::default();
        let result = execute_replay(staging.path(), &trace, |run| {
            run.repeat_acceptance();
            run.end(v1::Phase::Bootstrap);
            let manifest = run.artifacts();
            run.repeat_acceptance();
            run.success(manifest);
        })?;
        assert_eq!(result.report.outcome(), v1::Outcome::Success);
        assert!(result.artifacts.is_some());
        // Start, one log grant, one file grant, and one verification ack.
        assert_eq!(*trace.sent.borrow(), [1, 2, 3, 4]);
        assert!(trace.reaped.get());
        Ok(())
    }

    #[test]
    fn repeated_acceptance_with_a_different_digest_signals_cancel_and_reaps() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace::default();
        let error = execute_replay(staging.path(), &trace, |run| {
            run.push(Body::Accepted(v1::Accepted {
                spec_sha256: vec![0; 32],
            }));
        })
        .expect_err("a mismatched acceptance must close the session");
        assert!(error.to_string().contains("different digest"));
        assert!(!error.is::<ReapError>());
        assert_eq!(trace.cancel.get(), Some(StopReason::Canceled));
        assert!(trace.reaped.get());
        Ok(())
    }

    #[test]
    fn repeated_acceptance_does_not_extend_heartbeat_or_log_idle_deadlines() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for (repeat_at, late_report, heartbeat) in [(150, 425, false), (250, 575, true)] {
            let trace = Trace::default();
            let result = execute_replay(staging.path(), &trace, |run| {
                run.delay = Duration::from_millis(repeat_at);
                if heartbeat {
                    run.push(Body::Heartbeat(v1::Heartbeat {}));
                }
                run.repeat_acceptance();
                run.delay = Duration::from_millis(late_report);
                run.push(Body::Finished(v1::Finished {
                    report: Some(v1::BuildReport {
                        outcome: v1::Outcome::InfrastructureFailure.into(),
                        ..Default::default()
                    }),
                }));
            })?;
            assert_eq!(trace.acceptances.get(), 2, "the repeat was received");
            assert_eq!(result.report.outcome(), v1::Outcome::Timeout);
            assert_eq!(trace.cancel.get(), Some(StopReason::Timeout));
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn cleanup_failure_is_distinguishable_from_a_cleanly_reaped_disconnect() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for reap_failure in [false, true] {
            let trace = Trace {
                disconnect: true,
                reap_failure,
                ..Trace::default()
            };
            let error = execute_replay(staging.path(), &trace, |_| {})
                .expect_err("a disconnected run cannot succeed");
            assert_eq!(error.is::<ReapError>(), reap_failure);
            assert!(format!("{error:#}").contains("runner disconnected"));
            assert_eq!(trace.cancel.get(), Some(StopReason::Canceled));
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn lease_expiry_while_receiving_success_discards_verified_artifacts() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace {
            lease_on_finish: true,
            ..Trace::default()
        };
        let result = execute_replay(staging.path(), &trace, |run| {
            run.end(v1::Phase::Bootstrap);
            let manifest = run.artifacts();
            run.success(manifest);
        })?;
        assert_eq!(result.report.outcome(), v1::Outcome::Canceled);
        assert!(result.artifacts.is_none());
        assert_eq!(trace.cancel.get(), Some(StopReason::LeaseExpired));
        assert_eq!(staging.path().read_dir()?.count(), 0);
        Ok(())
    }

    #[test]
    fn each_of_handshake_wall_heartbeat_and_idle_can_time_out() -> Result<()> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for (wall, heartbeat, idle) in [
            (4, None, None),
            (1, Some(2), Some(3)),
            (3, Some(1), Some(2)),
            (2, Some(3), Some(1)),
        ] {
            let deadlines = Deadlines {
                handshake: at(1),
                wall: at(wall),
                heartbeat: heartbeat.map(at),
                idle: idle.map(at),
                start_timeout_is_error: false,
            };
            let cancellation = Cancellation::default();
            assert_eq!(deadlines.stop(start, &cancellation)?, None);
            assert_eq!(
                deadlines.stop(at(1), &cancellation)?,
                Some(StopReason::Timeout)
            );
        }
        Ok(())
    }

    #[test]
    fn delayed_start_deadline_check_does_not_turn_handshake_into_wall_timeout() -> Result<()> {
        let now = Instant::now();
        for wall_first in [false, true] {
            let deadlines = Deadlines {
                handshake: now + Duration::from_millis(2),
                wall: now + Duration::from_millis(if wall_first { 1 } else { 2 }),
                heartbeat: None,
                idle: None,
                start_timeout_is_error: true,
            };
            let cancellation = Cancellation::default();
            let result = deadlines.stop(now + Duration::from_millis(3), &cancellation);
            if wall_first {
                assert_eq!(result?, Some(StopReason::Timeout));
            } else {
                assert!(
                    result
                        .expect_err("handshake deadline won")
                        .is::<StartTimeout>()
                );
                assert!(cancellation.reason().is_none());
            }
        }
        Ok(())
    }
    #[test]
    fn gaps_and_overruns_are_rejected_before_emitting_log_events() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for (offset, data) in [(1, vec![1]), (0, vec![1; 4_097])] {
            let trace = Trace::default();
            let error = execute_replay(staging.path(), &trace, |run| {
                run.push(Body::Log(v1::Log { offset, data }));
            })
            .expect_err("out-of-range logs must fail supervision");
            assert!(error.to_string().contains("invalid log range"));
            assert_eq!(trace.logs.get(), 0);
            assert!(trace.reaped.get());
        }
        Ok(())
    }

    #[test]
    fn malformed_failure_stage_prevents_acceptance_of_terminal_report() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let trace = Trace::default();
        let error = execute_replay(staging.path(), &trace, |run| {
            run.push(Body::Finished(v1::Finished {
                report: Some(v1::BuildReport {
                    outcome: v1::Outcome::RecipeFailure.into(),
                    failure_stage: Some(v1::Phase::Build.into()),
                    ..Default::default()
                }),
            }));
        })
        .expect_err("the run was in Bootstrap, not Build");
        assert!(error.to_string().contains("failure stage"));
        assert!(trace.reaped.get());
        Ok(())
    }

    fn manifest(data: &[u8]) -> Manifest {
        Manifest {
            files: vec![FileEntry {
                id: 1,
                relative_name: "patch.rpm".into(),
                size_bytes: data.len() as u64,
                sha256: Sha256::digest(data).to_vec(),
                md5: Md5::digest(data).to_vec(),
                role: FileRole::MainPackage as i32,
            }],
        }
    }

    fn pesign_handoff_spec() -> (v1::BuildSpec, TrustedProfile) {
        let (mut spec, profile) = project_material_spec(&["_projectcert.crt"]);
        spec.required_features.push(PESIGN_HANDOFF_FEATURE.into());
        (spec, profile)
    }

    fn empty_sidecar_manifest(name: &str, role: FileRole) -> Manifest {
        let mut manifest = manifest(ARTIFACT_DATA);
        manifest.files.push(FileEntry {
            id: 2,
            relative_name: name.into(),
            size_bytes: 0,
            sha256: Sha256::digest(b"").to_vec(),
            md5: Md5::digest(b"").to_vec(),
            role: role.into(),
        });
        manifest
    }

    #[test]
    fn pesign_handoff_verifies_empty_sidecars_without_file_chunks_or_credit() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for name in ["pesign-spec-macros", "demo.rpmlintrc"] {
            let trace = Trace::default();
            let mut manifest_seq = 0;
            let result =
                execute_replay_with_spec(staging.path(), &trace, pesign_handoff_spec(), |run| {
                    run.end(v1::Phase::Bootstrap);
                    let manifest = empty_sidecar_manifest(name, FileRole::Auxiliary);
                    run.stream_artifacts(&manifest);
                    manifest_seq = run.control;
                    run.success(manifest);
                })?;
            let artifacts = result.artifacts.context("expected verified artifacts")?;
            assert_eq!(
                std::fs::read(artifacts.path().join("patch.rpm"))?,
                ARTIFACT_DATA
            );
            assert_eq!(std::fs::metadata(artifacts.path().join(name))?.len(), 0);
            assert_eq!(
                *trace.file_windows.borrow(),
                [(1, ARTIFACT_DATA.len() as u64)]
            );
            assert_eq!(trace.verified.get(), Some(manifest_seq));
        }
        Ok(())
    }

    #[test]
    fn pesign_handoff_requires_both_empty_sidecar_digests_before_granting_credit() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for bad_sha in [false, true] {
            let trace = Trace::default();
            let error =
                execute_replay_with_spec(staging.path(), &trace, pesign_handoff_spec(), |run| {
                    run.end(v1::Phase::Bootstrap);
                    let mut manifest =
                        empty_sidecar_manifest("pesign-spec-macros", FileRole::Auxiliary);
                    let sidecar = &mut manifest.files[1];
                    let digest = if bad_sha {
                        &mut sidecar.sha256
                    } else {
                        &mut sidecar.md5
                    };
                    digest[0] ^= 1;
                    run.stream_artifacts(&manifest);
                })
                .expect_err("a sidecar with the wrong empty digest must be rejected");
            assert!(error.to_string().contains("output digest mismatch"));
            assert!(trace.file_windows.borrow().is_empty());
            assert_eq!(trace.verified.get(), None);
            assert_eq!(staging.path().read_dir()?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn only_pesign_handoff_auxiliary_sidecars_can_be_empty() -> Result<()> {
        let staging = tempfile::tempdir()?;
        for (spec, name, role) in [
            (
                project_material_spec(&["_projectcert.crt"]),
                "pesign-spec-macros",
                FileRole::Auxiliary,
            ),
            (
                pesign_repackage_spec(),
                "demo.rpmlintrc",
                FileRole::Auxiliary,
            ),
            (pesign_handoff_spec(), "demo.rpmlintrc", FileRole::Package),
            (
                pesign_handoff_spec(),
                "pesign-repackage.spec",
                FileRole::Auxiliary,
            ),
            (pesign_handoff_spec(), "demo.rpm", FileRole::Package),
            (
                pesign_handoff_spec(),
                "demo.src.rpm",
                FileRole::SourcePackage,
            ),
        ] {
            let trace = Trace::default();
            let error = execute_replay_with_spec(staging.path(), &trace, spec, |run| {
                run.end(v1::Phase::Bootstrap);
                run.stream_artifacts(&empty_sidecar_manifest(name, role));
            })
            .expect_err("zero-byte artifact outside the sidecar exception must be rejected");
            assert!(error.to_string().contains("empty output artifact"));
            assert!(trace.file_windows.borrow().is_empty());
            assert_eq!(trace.verified.get(), None);
        }
        Ok(())
    }

    #[test]
    fn stage_requires_contiguous_verified_file_data() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut stage = Stage::new(root.path(), manifest(b"abcdef"), 5, false)?;
        assert!(
            stage
                .write(File {
                    id: 1,
                    offset: 3,
                    data: b"def".to_vec()
                })
                .is_err()
        );
        assert!(
            stage
                .write(File {
                    id: 1,
                    offset: 0,
                    data: b"abcdefg".to_vec()
                })
                .is_err()
        );
        stage.write(File {
            id: 1,
            offset: 0,
            data: b"abc".to_vec(),
        })?;
        stage.write(File {
            id: 1,
            offset: 3,
            data: b"def".to_vec(),
        })?;
        assert!(
            stage
                .write(File {
                    id: 1,
                    offset: 0,
                    data: b"abc".to_vec()
                })
                .is_err()
        );
        assert_eq!(
            std::fs::read(stage.dir.path().join("patch.rpm"))?,
            b"abcdef"
        );
        Ok(())
    }

    #[test]
    fn stage_rejects_digest_mismatch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut stage = Stage::new(root.path(), manifest(b"abcdef"), 5, false)?;
        assert!(
            stage
                .write(File {
                    id: 1,
                    offset: 0,
                    data: b"abcdeg".to_vec()
                })
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn first_cancel_wins_and_late_result_cannot_seal() {
        let stop = Cancellation::default();
        stop.stop(StopReason::LeaseExpired);
        stop.stop(StopReason::Timeout);
        assert!(!stop.seal());
        assert_eq!(stop.reason(), Some(StopReason::LeaseExpired));
    }
}
