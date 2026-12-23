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
        BuildReport, Cancel, Envelope, Manifest, Outcome, Phase, Start, StopReason, VerifiedAck,
        WindowAck, envelope::Body, window_ack,
    },
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::core::{TrustedProfile, ValidatedSpec, validate, validate_manifest};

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
    mut events: impl FnMut(&Body),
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
    let spec = validate(&start, run_id, profile, meta.len())?;
    if let Some(reason) = cancellation.reason() {
        return Ok(stopped(reason));
    }
    let mut transport = launch(objects, &spec)?;
    let result = supervise(
        &mut transport,
        start,
        &spec,
        staging,
        cancellation,
        &mut events,
    );
    transport.reap().context("reap isolated build")?;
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
    staging: &Path,
    cancellation: &Cancellation,
    events: &mut impl FnMut(&Body),
) -> Result<RunResult> {
    let run_id = &spec.spec().run_id;
    let limits = spec.spec().limits.as_ref().context("missing limits")?;
    let now = Instant::now();
    let handshake = now
        .checked_add(Duration::from_millis(limits.handshake_timeout_ms))
        .context("invalid handshake timeout")?;
    let wall = now
        .checked_add(Duration::from_millis(limits.wall_timeout_ms))
        .context("invalid wall timeout")?;
    let digest = start.spec_sha256.clone();
    transport.send(envelope(run_id, 1, Body::Start(start)), handshake.min(wall))?;
    grant(
        transport,
        run_id,
        2,
        window_ack::Stream::Log(window_ack::LogStream {}),
        limits.max_log_bytes,
        handshake.min(wall),
    )?;
    let mut receive = Receive::default();
    let mut send_seq = 3;
    let mut heartbeat = handshake;
    loop {
        let now = Instant::now();
        let deadline = if receive.accepted {
            wall.min(heartbeat)
        } else {
            handshake.min(wall)
        };
        if now >= deadline {
            cancellation.stop(StopReason::Timeout);
        }
        if let Some(reason) = cancellation.reason() {
            // Cleanup is authoritative; the cooperative stop is best-effort.
            let _ = transport.send(
                envelope(
                    run_id,
                    send_seq,
                    Body::Cancel(Cancel {
                        reason: reason as i32,
                    }),
                ),
                now + Duration::from_millis(100),
            );
            return Ok(stopped(reason));
        }
        let Some(message) = transport.receive(deadline.min(now + Duration::from_millis(25)))?
        else {
            continue;
        };
        ensure!(
            message.run_id == *run_id
                && message.major == PROTOCOL_MAJOR
                && message.minor == PROTOCOL_MINOR,
            "message does not belong to this runner session"
        );
        let body = message.body.context("empty runner frame")?;
        receive.sequence(&body, message.seq)?;
        if !matches!(body, Body::File(_) | Body::Log(_)) {
            heartbeat = Instant::now()
                .checked_add(Duration::from_millis(limits.heartbeat_timeout_ms))
                .context("invalid heartbeat timeout")?;
        }
        match body {
            Body::Accepted(value) => {
                ensure!(
                    value.spec_sha256 == digest,
                    "acceptance has a different digest"
                );
                receive.accepted = true;
            }
            _ if !receive.accepted => anyhow::bail!("runner event before acceptance"),
            Body::Manifest(manifest) => {
                ensure!(
                    receive.phase == Some(Phase::Collect) && receive.stage.is_none(),
                    "unexpected output manifest"
                );
                validate_manifest(&manifest, limits.max_output_bytes, limits.max_output_files)?;
                let stage = Stage::new(staging, manifest, message.seq)?;
                for entry in &stage.manifest.files {
                    grant(
                        transport,
                        run_id,
                        send_seq,
                        window_ack::Stream::FileId(entry.id),
                        entry.size_bytes,
                        deadline,
                    )?;
                    send_seq += 1;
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
                if stage.remaining == 0 {
                    transport.send(
                        envelope(
                            run_id,
                            send_seq,
                            Body::VerifiedAck(VerifiedAck {
                                manifest_seq: stage.seq,
                            }),
                        ),
                        deadline,
                    )?;
                    send_seq += 1;
                }
            }
            Body::Finished(value) => {
                let report = value.report.context("missing terminal report")?;
                let artifacts = if report.outcome == Outcome::Success as i32 {
                    let stage = receive.stage.context("success without output manifest")?;
                    ensure!(
                        stage.remaining == 0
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
                return Ok(RunResult { report, artifacts });
            }
            Body::Log(ref log) => {
                let end = receive
                    .log_offset
                    .checked_add(log.data.len() as u64)
                    .context("log offset overflow")?;
                ensure!(
                    !log.data.is_empty()
                        && log.data.len() <= obsr_proto::builder::MAX_CHUNK_BYTES
                        && log.offset == receive.log_offset
                        && end <= limits.max_log_bytes,
                    "invalid log range"
                );
                receive.log_offset = end;
                events(&body);
            }
            Body::PhaseStarted(ref value) => {
                ensure!(
                    receive.phase.is_none() && value.phase == receive.ended + 1,
                    "out-of-order phase start"
                );
                receive.phase = Some(Phase::try_from(value.phase)?);
                events(&body);
            }
            Body::PhaseEnded(ref value) => {
                ensure!(
                    receive
                        .phase
                        .take()
                        .is_some_and(|phase| phase as i32 == value.phase),
                    "out-of-order phase end"
                );
                receive.ended = value.phase;
                events(&body);
            }
            Body::Sample(_) | Body::Heartbeat(_) | Body::Stopping(_) => events(&body),
            _ => anyhow::bail!("unexpected runner control message"),
        }
    }
}

fn grant(
    transport: &mut impl Transport,
    run_id: &str,
    seq: u64,
    stream: window_ack::Stream,
    window_bytes: u64,
    deadline: Instant,
) -> Result<()> {
    transport.send(
        envelope(
            run_id,
            seq,
            Body::WindowAck(WindowAck {
                next_offset: 0,
                window_bytes,
                stream: Some(stream),
            }),
        ),
        deadline,
    )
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
    remaining: usize,
}

#[derive(Default)]
struct PendingFile {
    offset: u64,
    sha: Sha256,
    md5: Md5,
}

impl Stage {
    fn new(parent: &Path, manifest: Manifest, seq: u64) -> Result<Self> {
        let dir = tempfile::tempdir_in(parent)?;
        let mut files = HashMap::with_capacity(manifest.files.len());
        for (index, entry) in manifest.files.iter().enumerate() {
            ensure!(entry.size_bytes != 0, "empty RPM artifact");
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.path().join(&entry.relative_name))?;
            files.insert(entry.id, (index, PendingFile::default()));
        }
        Ok(Self {
            dir,
            manifest,
            remaining: files.len(),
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
        let end = chunk
            .offset
            .checked_add(chunk.data.len() as u64)
            .context("file offset overflow")?;
        ensure!(
            !chunk.data.is_empty()
                && chunk.data.len() <= obsr_proto::builder::MAX_CHUNK_BYTES
                && pending.offset == chunk.offset
                && end <= entry.size_bytes,
            "invalid output file range"
        );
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
            ensure!(
                pending.sha.finalize().as_slice() == entry.sha256
                    && pending.md5.finalize().as_slice() == entry.md5,
                "output digest mismatch"
            );
            self.remaining -= 1;
        }
        Ok(())
    }
}

fn stopped(reason: StopReason) -> RunResult {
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
    use anyhow::Result;
    use md5::Md5;
    use obsr_proto::builder::v1::{File, FileEntry, FileRole, Manifest, StopReason};
    use sha2::{Digest, Sha256};

    use super::{Cancellation, Stage};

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

    #[test]
    fn stage_requires_contiguous_verified_file_data() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut stage = Stage::new(root.path(), manifest(b"abcdef"), 5)?;
        assert!(
            stage
                .write(File {
                    id: 1,
                    offset: 3,
                    data: b"def".to_vec()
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
        let mut stage = Stage::new(root.path(), manifest(b"abcdef"), 5)?;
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
