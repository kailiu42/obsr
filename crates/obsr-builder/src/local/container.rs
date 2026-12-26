// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::File,
    io::Write,
    os::unix::fs::FileTypeExt,
    path::Path,
    task::Poll,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use obsr_proto::builder::{
    encode_frame,
    v1::{Envelope, Outcome, envelope::Body},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};

use crate::{
    driver::{Cancellation, ReapError, Transport},
    kvm::Frame,
};

use super::{LocalBudget, LocalProfile, LocalStart};

/// Launch parameters for a trusted rootless OCI invocation.
#[derive(Debug)]
pub struct ContainerLaunch<'a> {
    /// Arguments for `obsr-builder-runner`, excluding the executable itself.
    pub args: [String; 5],
    /// Bind at `/buildroot` with exclusive rw,exec,nosuid,nodev and private propagation.
    pub root: &'a Path,
    /// Bind read-only at `/objects` when present. Enter must not mount any objects.
    pub objects: Option<&'a Path>,
    /// Grant `CAP_SETFCAP` in permitted, effective and bounding sets iff true.
    /// Only Arch install sets this. Never grant it in inheritable or ambient sets.
    pub setfcap: bool,
    /// Hard cgroup and root-disk ceilings.
    pub budget: LocalBudget,
    /// Run identifier for naming the isolated container.
    pub run_id: &'a str,
}

/// CLI-side trusted launcher for a rootless OCI container.
pub trait ContainerLauncher {
    /// Start the fixed runner with private pipes, no network and read-only tooling.
    ///
    /// Provide a dedicated PID, user and cgroup namespace, `no_new_privs`, the
    /// profile's exact ID mapping, and cgroup CPU/memory/PID and rootfs limits.
    /// Recreate private `/buildroot/proc`, `/buildroot/dev`, `/buildroot/dev/pts`,
    /// `/buildroot/dev/shm` and `/buildroot/run` mounts. Do not inherit host home,
    /// credentials, agent sockets, or host environment.
    ///
    /// At runner exec, the permitted, effective and bounding sets may contain
    /// only `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`, `SETGID`, `SETUID` and
    /// `SYS_CHROOT`, plus `SETFCAP` as specified by [`ContainerLaunch::setfcap`].
    /// Leave inheritable and ambient sets empty. Runner preflight checks
    /// capability bounds and the required grant for Arch install.
    ///
    /// # Errors
    /// On failure, reclaim any partial launch or return a [`ReapError`] before
    /// the caller can release its root lock. Startup must be bounded by the
    /// requested handshake timeout.
    fn launch(&mut self, request: ContainerLaunch<'_>) -> Result<ContainerConnection>;
}

/// Private stdin/stdout pipes and ownership of a container's cleanup operation.
pub struct ContainerConnection {
    pub(super) input: File,
    pub(super) output: File,
    reap: Option<Box<dyn FnOnce(bool) -> Result<()>>>,
    frame: Frame,
    scratch: Vec<u8>,
    completed: bool,
}

impl std::fmt::Debug for ContainerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerConnection")
            .finish_non_exhaustive()
    }
}

impl ContainerConnection {
    /// Transfer the caller's private child stdin/stdout and bounded reap callback.
    ///
    /// The callback receives `true` only after success (or normal shell exit);
    /// it must confirm a clean runner exit. With `false`, it must stop and
    /// confirm destruction of the whole container, not just its client process.
    /// Return an error whenever the callback cannot prove it reaped the boundary.
    #[must_use]
    pub fn new(input: File, output: File, reap: impl FnOnce(bool) -> Result<()> + 'static) -> Self {
        Self {
            input,
            output,
            reap: Some(Box::new(reap)),
            frame: Frame::default(),
            scratch: Vec::new(),
            completed: false,
        }
    }

    pub(super) fn finish(mut self, completed: bool) -> Result<()> {
        let reap = self.reap.take().context("missing container cleanup")?;
        drop(self);
        reap(completed)
    }

    fn configure(
        &mut self,
        start: LocalStart,
        deadline: Instant,
        cancellation: &Cancellation,
    ) -> Result<()> {
        for pipe in [&self.input, &self.output] {
            ensure!(
                pipe.metadata()?.file_type().is_fifo(),
                "container runner requires private pipes"
            );
            fcntl_setfl(pipe, fcntl_getfl(pipe)? | OFlags::NONBLOCK)?;
        }
        let bytes = start.encode();
        send_bytes(&mut self.input, &bytes, deadline, Some(cancellation))
    }
}

impl Drop for ContainerConnection {
    fn drop(&mut self) {
        if let Some(reap) = self.reap.take() {
            let _ = reap(false);
        }
    }
}

impl Transport for ContainerConnection {
    fn send(&mut self, envelope: Envelope, deadline: Instant) -> Result<()> {
        if matches!(envelope.body, Some(Body::Cancel(_))) {
            self.completed = false;
        }
        self.scratch.clear();
        encode_frame(&envelope, &mut self.scratch)?;
        send_bytes(&mut self.input, &self.scratch, deadline, None)
    }

    fn receive(&mut self, deadline: Instant) -> Result<Option<Envelope>> {
        while ready(&self.output, PollFlags::IN, deadline)? {
            if let Poll::Ready(frame) = self.frame.read(&mut self.output)? {
                let frame = frame.context("container disconnected before Finished")?;
                self.completed = matches!(&frame.body, Some(Body::Finished(done))
                    if done.report.as_ref().is_some_and(|report| report.outcome() == Outcome::Success));
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    fn reap(self) -> Result<()> {
        let completed = self.completed;
        self.finish(completed)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "trusted container launch and cleanup inputs"
)]
pub(super) fn launch(
    launcher: &mut dyn ContainerLauncher,
    profile: &LocalProfile,
    budget: LocalBudget,
    start: LocalStart,
    run_id: &str,
    root: &Path,
    objects: Option<&Path>,
    setfcap: bool,
    cancellation: &Cancellation,
) -> Result<ContainerConnection> {
    let deadline = Instant::now() + budget.handshake_timeout.min(budget.wall_timeout);
    let mut connection = launcher.launch(ContainerLaunch {
        args: [
            "--local".into(),
            start.mode.as_str().into(),
            profile.trusted.id.clone(),
            profile.trusted.bootstrap_id.clone(),
            hex::encode(profile.trusted.bootstrap_sha256),
        ],
        root,
        objects,
        setfcap,
        budget,
        run_id,
    })?;
    if let Err(error) = connection.configure(start, deadline, cancellation) {
        connection.finish(false).map_err(ReapError::new)?;
        return Err(error).context("start local container runner");
    }
    Ok(connection)
}

fn send_bytes(
    file: &mut File,
    mut bytes: &[u8],
    deadline: Instant,
    cancellation: Option<&Cancellation>,
) -> Result<()> {
    while !bytes.is_empty() {
        let now = Instant::now();
        ensure!(now < deadline, "container control send timed out");
        ensure!(
            cancellation.is_none_or(|stop| stop.reason().is_none()),
            "local session canceled"
        );
        if !ready(
            file,
            PollFlags::OUT,
            deadline.min(now + Duration::from_millis(25)),
        )? {
            continue;
        }
        match file.write(bytes) {
            Ok(0) => bail!("container control pipe closed"),
            Ok(count) => bytes = &bytes[count..],
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e).context("write local container control pipe"),
        }
    }
    Ok(())
}

fn ready(file: &File, interest: PollFlags, deadline: Instant) -> Result<bool> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let timeout =
            Timespec::try_from(remaining).context("invalid container control deadline")?;
        match poll(&mut [PollFd::new(file, interest)], Some(&timeout)) {
            Ok(count) => return Ok(count != 0),
            Err(Errno::INTR) => {}
            Err(error) => return Err(error).context("poll local container control pipe"),
        }
    }
}
