use std::ffi::{OsStr, OsString};
use std::fs::Metadata;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, ensure};
use obsr_model::xml::BuildInfo;
use obsr_proto::worker::v1::{CancelMode, JobOutcome};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::process::{Child, Command};
use tokio::signal::unix::{self, SignalKind};
use tokio::sync::{mpsc, watch};
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::cgroup::JobCgroup;
use crate::config::WorkerConfig;

use super::VmType;
use super::args;
use super::telemetry::{SAMPLE_INTERVAL, Samples};
use super::vm::{self, PodmanRecipe};
use crate::slot::DrainCause;

const LOGFILE: &str = ".build.log";
const LOG_POLL: Duration = Duration::from_millis(250);
pub(crate) const LOG_TAIL: usize = 10_240;
const KERNEL_LOG_TAIL: usize = 250;
const LOG_SCAN_PER_POLL: u64 = 256 * 1024;

pub(super) enum End {
    Exited {
        code: Option<i32>,
        package_error: bool,
        setup_failed: bool,
    },
    Stopped(JobOutcome),
    Unreaped(DrainCause),
}

enum Completion {
    Exited,
    Stopped(JobOutcome),
    Unreaped(anyhow::Error),
}

pub(super) struct Launch<'a> {
    pub argv: &'a [OsString],
    pub podman: Option<&'a PodmanRecipe>,
    pub group: Option<&'a JobCgroup>,
}

pub(super) async fn run(
    cfg: &WorkerConfig,
    root: &Path,
    info: &BuildInfo,
    launch: Launch<'_>,
    stop: watch::Receiver<CancelMode>,
    sysrq: mpsc::Receiver<String>,
    samples: &mut Samples,
) -> Result<End> {
    let mut monitor = Monitor {
        cfg,
        root,
        info,
        launch,
        samples,
        started: Instant::now(),
        build_root: vm::build_root(root),
        log: LogWatch::new(root),
    };
    let end = run_inner(&mut monitor, stop, sysrq).await;
    if let Some(group) = monitor.launch.group {
        let cleanup = async {
            // Reap backend state before cgroup.kill, including on an error
            // path or a normal exit with descendants left in the slot.
            let backend = if group.populated()? {
                kill(
                    cfg,
                    root,
                    monitor.launch.podman,
                    Some(group),
                    cfg.build.kill_grace,
                )
                .await
            } else {
                Ok(())
            };
            // On failed teardown leave the cgroup directory for startup to
            // retry backend cleanup with the persisted namespace handles.
            if backend.is_err() || matches!(end, Ok(End::Unreaped(_))) {
                group.reap(cfg.build.kill_grace).await?;
                backend
            } else {
                group.cleanup(cfg.build.kill_grace).await
            }
        };
        if let Err(error) = cleanup.await {
            if let Err(log_error) =
                note(root, &format!("could not reap build cgroup: {error:#}")).await
            {
                tracing::warn!(%log_error, "could not write cgroup cleanup diagnostic");
            }
            return Ok(End::Unreaped(DrainCause::with_error(
                "cgroup_cleanup",
                error,
            )));
        }
    }
    end
}

struct Monitor<'a> {
    cfg: &'a WorkerConfig,
    root: &'a Path,
    info: &'a BuildInfo,
    launch: Launch<'a>,
    samples: &'a mut Samples,
    started: Instant,
    build_root: std::path::PathBuf,
    log: LogWatch,
}

async fn run_inner(
    monitor: &mut Monitor<'_>,
    stop: watch::Receiver<CancelMode>,
    sysrq: mpsc::Receiver<String>,
) -> Result<End> {
    let mode = *stop.borrow();
    if mode != CancelMode::Unspecified {
        return Ok(End::Stopped(cancelled(mode)));
    }

    let Monitor {
        cfg, root, info, ..
    } = *monitor;
    let (program, args) = monitor
        .launch
        .argv
        .split_first()
        .context("empty obs-build command")?;
    let mut command = if let Some(group) = monitor.launch.group {
        let prefix = group.launcher(root)?;
        let mut cmd = command(&prefix[0], root);
        cmd.args(&prefix[1..]).arg(program);
        cmd
    } else {
        command(program, root)
    };
    let podman_config = match monitor.launch.group {
        Some(group) => group.podman_config(root)?,
        None => None,
    };
    if let Some(config) = &podman_config {
        command.env("CONTAINERS_CONF_OVERRIDE", config.path());
    }
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    monitor.started = Instant::now();
    let mut child = Group::spawn(&mut command).context("launching obs-build")?;
    let stdout = child
        .child
        .stdout
        .take()
        .context("capturing obs-build stdout")?;
    let stderr = child
        .child
        .stderr
        .take()
        .context("capturing obs-build stderr")?;
    // obs-build tees to --logfile and may replace its inode. Drain the separate
    // pipes, retaining only enough output to diagnose errors before it logs.
    let mut stdout_tail = Vec::new();
    let mut stderr_tail = Vec::new();
    let output = {
        let capture = async {
            tokio::try_join!(
                capture_tail(stdout, &mut stdout_tail),
                capture_tail(stderr, &mut stderr_tail)
            )
        };
        tokio::pin!(capture);
        let (completion, captured) = {
            let supervise = supervise(monitor, &mut child, stop, sysrq);
            tokio::pin!(supervise);
            tokio::select! {
                end = &mut supervise => (end?, None),
                captured = &mut capture => (supervise.await?, Some(captured)),
            }
        };
        match completion {
            Completion::Stopped(outcome) => return Ok(End::Stopped(outcome)),
            Completion::Unreaped(error) => {
                return Ok(End::Unreaped(DrainCause::with_error(
                    "unreaped_process",
                    error,
                )));
            }
            Completion::Exited => {}
        }
        monitor
            .samples
            .observe(monitor.launch.group, None, monitor.started.elapsed())
            .await;
        match captured {
            Some(captured) => Some(captured),
            None => time::timeout(cfg.build.kill_grace, capture).await.ok(),
        }
    };

    // Descendants can keep stdout or stderr open after the leader exits.
    // Kill the group regardless, but keep the leader's observed exit status.
    let mut code = match child.kill_and_wait().await {
        Ok(status) => status.code(),
        Err(error) => {
            let _ = note(root, &format!("could not reap obs-build: {error:#}")).await;
            return Ok(End::Unreaped(DrainCause::with_error(
                "unreaped_process",
                error,
            )));
        }
    };
    let setup_failed = monitor
        .launch
        .group
        .is_some_and(|group| !group.launch_ready(root));
    if setup_failed {
        // A broken host namespace is not specific to this assignment.
        code = Some(4);
    }
    let pipes_open = output
        .transpose()
        .context("reading obs-build diagnostics")?
        .is_none();
    let path = root.join(LOGFILE);
    let mut log = read_log(&path)?;
    if log.as_ref().is_none_or(|(_, meta)| meta.len() == 0)
        && (!stdout_tail.is_empty() || !stderr_tail.is_empty())
    {
        let (mut writable, _) = log_file(&path, OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE)?;
        writable.write_all(&stdout_tail).await?;
        writable.write_all(&stderr_tail).await?;
        writable.flush().await?;
        log = read_log(&path)?;
    }
    let mut package_error = false;
    if let Some((mut file, meta)) = log {
        let limits = Limits::new(cfg, info);
        let host_error = matches!(code, Some(3 | 4));
        if host_error && !setup_failed {
            package_error = package_fault(&read_tail(&mut file, meta.len(), LOG_TAIL).await?);
        }
        if limits.size_exceeded(meta.len()) {
            truncate(root, limits.size).await?;
            if !host_error {
                return Ok(End::Stopped(JobOutcome::Failed));
            }
        } else {
            monitor
                .log
                .observe(
                    &mut file,
                    &meta,
                    monitor.samples,
                    monitor.started,
                    meta.len(),
                )
                .await;
        }
    }
    if setup_failed {
        let _ = note(root, "could not enter the Podman build cgroup namespace").await;
    }
    if pipes_open {
        note(root, "obs-build exited but left its output pipes open").await?;
    }
    Ok(End::Exited {
        code,
        package_error,
        setup_failed,
    })
}

async fn supervise(
    monitor: &mut Monitor<'_>,
    child: &mut Group,
    mut stop: watch::Receiver<CancelMode>,
    mut sysrq: mpsc::Receiver<String>,
) -> Result<Completion> {
    let Monitor {
        cfg, root, info, ..
    } = *monitor;
    let limits = Limits::new(cfg, info);
    let mut poll = time::interval(LOG_POLL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sample = time::interval(SAMPLE_INTERVAL);
    sample.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let timeout = time::sleep(cfg.build.timeout);
    tokio::pin!(timeout);
    let supports_sysrq = cfg.build.vm_type.supports_sysrq();
    let mut sysrq_open = true;
    let mut sysrq_child = None;
    let reason = loop {
        let mode = *stop.borrow_and_update();
        if mode != CancelMode::Unspecified {
            break StopReason::Cancelled(mode);
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() {
                    break StopReason::Cancelled(CancelMode::Discard);
                }
            }
            exited = child.exited() => {
                match exited {
                    Ok(()) => return Ok(Completion::Exited),
                    Err(error) => break StopReason::Monitor(error),
                }
            }
            () = &mut timeout => break StopReason::Timeout,
            _ = poll.tick() => {
                match monitor.log.check(limits, monitor.samples, monitor.started).await {
                    // The leader may have exited during the logfile read.
                    Ok(Some(StopReason::Kernel)) => match child.has_exited() {
                        Ok(true) => return Ok(Completion::Exited),
                        Ok(false) => break StopReason::Kernel,
                        Err(error) => break StopReason::Monitor(error),
                    },
                    Ok(Some(reason)) => break reason,
                    Ok(None) => {}
                    Err(error) => break StopReason::Monitor(error),
                }
            }
            _ = sample.tick() => {
                monitor.samples.observe(
                    monitor.launch.group, Some(&monitor.build_root), monitor.started.elapsed(),
                ).await;
            }
            key = sysrq.recv(), if sysrq_open && sysrq_child.is_none() => {
                match key {
                    Some(_) if !supports_sysrq => tracing::debug!("isolation backend does not support sysrq"),
                    Some(key) if valid_sysrq(&key) => {
                        let mut cmd = control(cfg, root, monitor.launch.podman, None)?;
                        cmd.args(["--sysrq", key.as_str()]);
                        match Group::spawn(&mut cmd) {
                            Ok(child) => sysrq_child = Some((child, Instant::now())),
                            Err(error) => tracing::warn!(%error, "could not launch obs-build sysrq"),
                        }
                    }
                    Some(_) => tracing::warn!("ignoring invalid obs-build sysrq key"),
                    None => sysrq_open = false,
                }
            }
            result = wait_sysrq(&mut sysrq_child, cfg.build.kill_grace), if sysrq_child.is_some() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "obs-build sysrq failed");
                }
                sysrq_child = None;
            }
        }
    };
    drop(sysrq_child);

    if let Err(error) = stop_build(cfg, root, &monitor.launch, child).await {
        let _ = note(root, &format!("could not reap obs-build: {error:#}")).await;
        return Ok(Completion::Unreaped(error));
    }
    let mode = *stop.borrow();
    let outcome = match reason {
        StopReason::Cancelled(mode) => {
            note(root, "build cancelled").await?;
            cancelled(mode)
        }
        StopReason::Timeout => {
            note(root, "build timed out").await?;
            JobOutcome::Failed
        }
        StopReason::Size => {
            truncate(root, limits.size).await?;
            JobOutcome::Failed
        }
        StopReason::Idle => {
            note(root, "build produced no output within the log idle limit").await?;
            JobOutcome::Failed
        }
        StopReason::Kernel => {
            note(
                root,
                "guest kernel stopped functioning; retrying on another host",
            )
            .await?;
            JobOutcome::Badhost
        }
        StopReason::Monitor(error) => return Err(error),
    };
    Ok(Completion::Stopped(if mode == CancelMode::Unspecified {
        outcome
    } else {
        cancelled(mode)
    }))
}

pub(super) fn cancelled(mode: CancelMode) -> JobOutcome {
    match mode {
        CancelMode::Kill => JobOutcome::Failed,
        _ => JobOutcome::Badhost,
    }
}

fn valid_sysrq(key: &str) -> bool {
    matches!(key.as_bytes(), [byte] if byte.is_ascii_alphanumeric())
}

async fn wait_sysrq(sysrq: &mut Option<(Group, Instant)>, grace: Duration) -> Result<()> {
    let (child, started) = sysrq.as_mut().context("no obs-build sysrq command")?;
    let status = time::timeout_at(*started + grace, child.wait())
        .await
        .context("obs-build --sysrq timed out")??;
    ensure!(status.success(), "obs-build --sysrq exited with {status}");
    Ok(())
}

pub(super) async fn kill_stale(
    cfg: &WorkerConfig,
    root: &Path,
    podman: Option<&PodmanRecipe>,
    group: Option<&JobCgroup>,
) -> Result<()> {
    if cfg.build.vm_type == VmType::Podman && podman.is_none() {
        // No valid persisted name means this slot never launched a container.
        return Ok(());
    }
    kill(cfg, root, podman, group, cfg.build.kill_grace).await
}

async fn stop_build(
    cfg: &WorkerConfig,
    root: &Path,
    launch: &Launch<'_>,
    child: &mut Group,
) -> Result<()> {
    let grace = cfg.build.kill_grace;
    let start = Instant::now();
    let backend = kill(cfg, root, launch.podman, launch.group, grace).await;
    match &backend {
        Ok(()) => {
            let left = grace.saturating_sub(start.elapsed());
            if let Ok(Err(error)) = time::timeout(left, child.exited()).await {
                tracing::warn!(%error, "could not wait for obs-build after its kill command");
            }
        }
        Err(error) => tracing::warn!(%error, "obs-build kill failed; terminating process group"),
    }

    time::timeout(grace, child.kill_and_wait())
        .await
        .context("waiting for killed obs-build")??;
    if launch.group.is_some() && cfg.build.vm_type == VmType::Podman {
        backend?;
    }
    Ok(())
}

async fn kill(
    cfg: &WorkerConfig,
    root: &Path,
    podman: Option<&PodmanRecipe>,
    group: Option<&JobCgroup>,
    grace: Duration,
) -> Result<()> {
    let namespace = group.and_then(|group| group.namespace_prefix(root));
    let mut cmd = control(cfg, root, podman, namespace.as_deref())?;
    let podman_config = match group {
        Some(group) => group.podman_config(root)?,
        None => None,
    };
    if let Some(config) = &podman_config {
        cmd.env("CONTAINERS_CONF_OVERRIDE", config.path());
    }
    cmd.arg("--kill");
    let backend = async {
        let mut child = Group::spawn(&mut cmd).context("launching obs-build --kill")?;
        let status = child.wait_bounded(grace).await?;
        ensure!(status.success(), "obs-build --kill exited with {status}");
        Ok(())
    };
    let status = backend.await;
    if let (Some(group), Some(recipe), Some(namespace), Some(config)) =
        (group, podman, namespace, podman_config)
    {
        // obs-build's Podman --kill stops the container but suppresses errors.
        // Explicitly remove its known name so detached or interrupted Podman
        // clients cannot leave the container registered as running.
        if let Err(error) = status {
            tracing::warn!(%error, "obs-build --kill failed; removing its Podman container");
        }
        let remove = || {
            let mut cmd = command(&namespace[0], &cfg.build.root_dir);
            cmd.args(&namespace[1..])
                .args(["podman", "rm", "--force", "--ignore", "--time", "0", "--"])
                .arg(podman_name(recipe))
                .env("CONTAINERS_CONF_OVERRIDE", config.path());
            cmd
        };
        if let Err(error) = remove_podman(remove(), grace).await {
            tracing::warn!(%error, "Podman removal did not complete; reaping the build cgroup");
            group.reap(grace).await?;
            remove_podman(remove(), grace).await?;
        }
        Ok(())
    } else {
        status
    }
}

fn podman_name(recipe: &PodmanRecipe) -> String {
    format!("build_{}", recipe.as_str().replace(':', "-"))
}

async fn remove_podman(mut command: Command, grace: Duration) -> Result<()> {
    let mut child = Group::spawn(&mut command).context("launching Podman container removal")?;
    let status = child.wait_bounded(grace).await?;
    ensure!(
        status.success(),
        "Podman container removal exited with {status}"
    );
    Ok(())
}

fn command(program: &OsStr, cwd: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir(cwd)
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn control(
    cfg: &WorkerConfig,
    root: &Path,
    podman: Option<&PodmanRecipe>,
    namespace: Option<&[OsString]>,
) -> Result<Command> {
    let program = cfg.build.obs_build()?.as_os_str();
    let mut cmd = if let Some((entry, args)) = namespace.and_then(<[OsString]>::split_first) {
        let mut cmd = command(entry, &cfg.build.root_dir);
        cmd.args(args).arg(program);
        cmd
    } else {
        command(program, &cfg.build.root_dir)
    };
    cmd.args(args::root_args(cfg, root));
    if let Some(recipe) = podman {
        // obs-build handles --kill before consuming positional recipe arguments.
        cmd.env("RECIPEFILE", recipe.as_str());
    }
    Ok(cmd)
}

struct Group {
    group: GroupId,
    child: Child,
    exit: unix::Signal,
}

impl Group {
    fn spawn(command: &mut Command) -> Result<Self> {
        let exit = unix::signal(SignalKind::child())?;
        let child = command.spawn()?;
        let pid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
            .filter(|pid| !pid.is_init())
            .context("obs-build has no process group ID")?;
        let group = GroupId(Some(pid));
        Ok(Self { child, group, exit })
    }

    fn has_exited(&self) -> Result<bool> {
        // Observe exit without reaping. The leader's PID cannot be recycled
        // until wait(), so the subsequent process-group signal is not racy.
        let pid = self.group.0.context("process group already stopped")?;
        let flags = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        Ok(waitid(WaitId::Pid(pid), flags)?.is_some())
    }

    async fn exited(&mut self) -> Result<()> {
        while !self.has_exited()? {
            self.exit.recv().await.context("SIGCHLD listener closed")?;
        }
        Ok(())
    }

    async fn kill_and_wait(&mut self) -> Result<ExitStatus> {
        self.group.kill()?;
        self.child.wait().await.context("reaping obs-build")
    }

    async fn wait(&mut self) -> Result<ExitStatus> {
        self.exited().await?;
        self.kill_and_wait().await
    }

    async fn wait_bounded(&mut self, grace: Duration) -> Result<ExitStatus> {
        match time::timeout(grace, self.wait()).await {
            Ok(status) => status,
            Err(error) => {
                time::timeout(grace, self.kill_and_wait())
                    .await
                    .context("waiting for killed obs-build control command")??;
                Err(error).context("obs-build control command timed out")
            }
        }
    }
}

struct GroupId(Option<Pid>);

impl GroupId {
    fn kill(&mut self) -> Result<()> {
        if let Some(pid) = self.0 {
            match kill_process_group(pid, Signal::KILL) {
                Ok(()) | Err(Errno::SRCH) => self.0 = None,
                Err(error) => return Err(error).context("signalling obs-build process group"),
            }
        }
        Ok(())
    }
}

impl Drop for GroupId {
    fn drop(&mut self) {
        if let Err(error) = self.kill() {
            tracing::warn!(%error, "could not kill dropped obs-build process group");
        }
    }
}

#[derive(Clone, Copy)]
struct Limits {
    size: u64,
    idle: Duration,
}

impl Limits {
    fn new(cfg: &WorkerConfig, info: &BuildInfo) -> Self {
        let size = info
            .logsizelimit
            .filter(|&size| size > 0)
            .map_or(cfg.build.logsizelimit, |size| {
                size.min(cfg.build.logsizelimit)
            });
        let idle = info
            .logidlelimit
            .filter(|&idle| idle > 0)
            .map_or(cfg.build.logidlelimit, |idle| {
                Duration::from_secs(idle).min(cfg.build.logidlelimit)
            });
        Self { size, idle }
    }

    fn size_exceeded(self, len: u64) -> bool {
        len > self.size
    }
}

enum StopReason {
    Cancelled(CancelMode),
    Timeout,
    Size,
    Idle,
    Kernel,
    Monitor(anyhow::Error),
}

struct LogWatch {
    path: std::path::PathBuf,
    seen: Option<(u64, u64, SystemTime)>,
    last_write: Instant,
    scanned: Option<(u64, u64, u64)>,
}

impl LogWatch {
    fn new(root: &Path) -> Self {
        Self {
            path: root.join(LOGFILE),
            seen: None,
            last_write: Instant::now(),
            scanned: None,
        }
    }

    async fn check(
        &mut self,
        limits: Limits,
        samples: &mut Samples,
        started: Instant,
    ) -> Result<Option<StopReason>> {
        if let Some((mut file, meta)) = read_log(&self.path)? {
            let len = meta.len();
            if limits.size_exceeded(len) {
                return Ok(Some(StopReason::Size));
            }
            let fingerprint = (meta.ino(), len, meta.modified()?);
            if self.seen != Some(fingerprint) {
                self.seen = Some(fingerprint);
                self.last_write = Instant::now();
                if len > KERNEL_LOG_TAIL as u64
                    && kernel_fault(&read_tail(&mut file, len, KERNEL_LOG_TAIL).await?)
                {
                    return Ok(Some(StopReason::Kernel));
                }
            }
            self.observe(&mut file, &meta, samples, started, LOG_SCAN_PER_POLL)
                .await;
        }
        if self.last_write.elapsed() >= limits.idle {
            return Ok(Some(StopReason::Idle));
        }
        Ok(None)
    }

    async fn observe(
        &mut self,
        file: &mut File,
        meta: &Metadata,
        samples: &mut Samples,
        started: Instant,
        budget: u64,
    ) {
        let (dev, ino, len) = (meta.dev(), meta.ino(), meta.len());
        let mut offset = match self.scanned {
            Some((prev_dev, prev_ino, offset))
                if (dev, ino) == (prev_dev, prev_ino) && offset <= len =>
            {
                offset
            }
            _ => 0,
        };
        let mut left = (len - offset).min(budget);
        if left == 0 {
            return;
        }
        let scan = async {
            file.seek(SeekFrom::Start(offset)).await?;
            let mut buffer = [0_u8; 8192];
            while left > 0 {
                let max = left.min(buffer.len() as u64) as usize;
                let count = file.read(&mut buffer[..max]).await?;
                if count == 0 {
                    break;
                }
                samples.log(&buffer[..count], started.elapsed());
                offset += count as u64;
                left -= count as u64;
            }
            io::Result::Ok(())
        };
        if let Err(error) = scan.await {
            tracing::debug!(%error, "could not scan build log for resource telemetry");
        }
        self.scanned = Some((dev, ino, offset));
    }
}

fn log_file(path: &Path, access: OFlags) -> Result<(File, Metadata)> {
    let flags = access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let fd = open(path, flags, Mode::RUSR | Mode::WUSR)?;
    let file = std::fs::File::from(fd);
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe build logfile"
    );
    Ok((File::from_std(file), metadata))
}

fn read_log(path: &Path) -> Result<Option<(File, Metadata)>> {
    match log_file(path, OFlags::RDONLY) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.downcast_ref::<Errno>() == Some(&Errno::NOENT) => Ok(None),
        Err(error) => Err(error).context("opening build logfile"),
    }
}

async fn read_tail(file: &mut File, len: u64, limit: usize) -> Result<Vec<u8>> {
    let start = len.saturating_sub(limit as u64);
    file.seek(SeekFrom::Start(start)).await?;
    let mut tail = Vec::with_capacity((len - start) as usize);
    file.take(limit as u64).read_to_end(&mut tail).await?;
    Ok(tail)
}

async fn capture_tail(mut pipe: impl AsyncRead + Unpin, tail: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        let overflow = (tail.len() + count).saturating_sub(LOG_TAIL);
        if overflow > 0 {
            tail.copy_within(overflow.., 0);
            tail.truncate(tail.len() - overflow);
        }
        tail.extend_from_slice(&buffer[..count]);
    }
}

/// Append a worker diagnostic without following links in the logfile path.
pub(crate) async fn note(root: &Path, message: &str) -> Result<()> {
    let (mut log, _) = log_file(
        &root.join(LOGFILE),
        OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE,
    )
    .context("opening logfile for build diagnostic")?;
    log.write_all(b"\nobsr-worker: ").await?;
    log.write_all(message.as_bytes()).await?;
    log.write_all(b"\n").await?;
    log.flush().await?;
    Ok(())
}

async fn truncate(root: &Path, size: u64) -> Result<()> {
    let (file, _) = log_file(&root.join(LOGFILE), OFlags::WRONLY)?;
    file.set_len(size).await?;
    note(root, "build exceeded the log size limit").await
}

fn kernel_fault(tail: &[u8]) -> bool {
    let tail = String::from_utf8_lossy(tail);
    if tail.contains("BUG: unable to handle kernel NULL pointer dereference at")
        || tail.contains("INFO: rcu_sched self-detected stall on CPU")
    {
        return true;
    }
    tail.lines().any(|line| {
        if let Some((_, message)) = line.split_once("( ")
            && let Some((code, _)) = message.split_once(" ) Data Storage Exception")
            && code.bytes().all(|byte| byte.is_ascii_digit())
            && !code.is_empty()
        {
            return true;
        }
        let Some((_, lockup)) = line.split_once("BUG: soft lockup - CPU#") else {
            return false;
        };
        let Some((cpu, seconds)) = lockup.split_once(" stuck for ") else {
            return false;
        };
        !cpu.is_empty()
            && cpu.bytes().all(|byte| byte.is_ascii_digit())
            && seconds
                .split_once('s')
                .and_then(|(duration, _)| duration.parse::<u64>().ok())
                .is_some_and(|duration| duration > 1800)
    })
}

pub(crate) fn package_fault(tail: &[u8]) -> bool {
    tail.split(|&byte| byte == b'\n').any(|line| {
        let line = strip_timestamp(line);
        let line = line.strip_prefix(b"run-init: ").unwrap_or(line);
        let Some(space) = line.iter().position(|&byte| byte == b' ') else {
            return false;
        };
        let Some(command) = line[..space].strip_suffix(b":") else {
            return false;
        };
        let message = &line[space + 1..];
        !command.is_empty()
            && !command.iter().any(u8::is_ascii_whitespace)
            && ((command.len() <= 3330 && message.starts_with(b"Exec format error"))
                || (command.len() <= 30
                    && message.starts_with(b"error while loading shared libraries: lib")))
    })
}

fn strip_timestamp(line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_prefix(b"[")
        && let Some(index) = rest.iter().position(|&byte| byte == b']')
        && let Some(seconds) = rest[..index].strip_suffix(b"s")
        && !seconds.is_empty()
        && seconds
            .iter()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_whitespace())
    {
        return rest[index + 1..].trim_ascii_start();
    }
    line
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use crate::cgroup::Cgroups;
    use crate::resources::MIB;

    use super::super::result_metadata::ObsStatistics;
    use super::*;

    const NULL_DEREFERENCE: &str = "BUG: unable to handle kernel NULL pointer dereference at";
    const REAL_TEST: &str = "executor::process::tests::real_delegated_podman";
    const CASE: &str = "OBSR_TEST_PODMAN_CGROUP_CASE";

    #[test]
    fn distinguishes_guest_faults_from_broken_packages() {
        let short_lockup = b"[ 20s] BUG: soft lockup - CPU#12 stuck for 23s! [make:1]";
        let stuck_guest = b"\xff\n[ 1999s] BUG: soft lockup - CPU#12 stuck for 1900s!";
        let bad_package = b"\xff\n[    5s] run-init: /.build/build: Exec format error";
        let missing_lib = b"[ 41s] /bin/sh: error while loading shared libraries: libgcc_s.so.1: cannot open shared object file";
        assert!(!kernel_fault(short_lockup));
        assert!(kernel_fault(stuck_guest));
        assert!(kernel_fault(b"SLOF: ( 300 ) Data Storage Exception"));
        assert!(!kernel_fault(bad_package));
        assert!(package_fault(bad_package));
        assert!(package_fault(missing_lib));
        assert!(!package_fault(
            b"compiler warned about an Exec format error"
        ));
    }

    #[tokio::test]
    async fn reaping_the_leader_closes_output_from_remaining_group_members() -> Result<()> {
        let mut command = command(OsStr::new("/bin/sh"), Path::new("/"));
        command.args(["-c", "sleep 5 &"]).stdout(Stdio::piped());
        let mut child = Group::spawn(&mut command)?;
        let stdout = child.child.stdout.take().context("test stdout")?;
        let short = Duration::from_secs(2);
        assert!(child.wait_bounded(short).await?.success());
        time::timeout(short, capture_tail(stdout, &mut Vec::new())).await??;
        Ok(())
    }

    #[tokio::test]
    async fn keeps_exit_status_and_captured_output_when_descendants_hold_open_pipes() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let end = run_shell(
            root.path(),
            &["printf 'build stdout\\n'; printf 'build stderr\\n' >&2; sleep 5 & exit 1"],
        )
        .await?;
        assert!(
            matches!(end, End::Exited { code: Some(1), .. }),
            "a pipe holder must not override the leader's failure status or drain the worker"
        );
        let log = tokio::fs::read_to_string(root.path().join(LOGFILE)).await?;
        assert!(log.contains("build stdout\n"), "{log}");
        assert!(log.contains("build stderr\n"), "{log}");
        assert!(log.contains("left its output pipes open"), "{log}");
        Ok(())
    }

    #[tokio::test]
    async fn ignores_kernel_signatures_in_diagnostics_captured_after_exit() -> Result<()> {
        for (status, code) in [("0", 0), ("1", 1)] {
            let root = tempfile::tempdir()?;
            let end = run_shell(
                root.path(),
                &[
                    "printf '%s\\n' \"$1\"; exit \"$2\"",
                    "obs-build",
                    NULL_DEREFERENCE,
                    status,
                ],
            )
            .await?;
            assert!(
                matches!(end, End::Exited { code: Some(actual), .. } if actual == code),
                "the kernel signature changed exit code {code}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn monitors_only_the_last_250_bytes_for_running_kernel_faults() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut log = LogWatch::new(root.path());
        let limits = Limits {
            size: 8192,
            idle: Duration::from_secs(30),
        };
        let stale = format!("{NULL_DEREFERENCE}\n{}", "x".repeat(250));
        let started = Instant::now();
        let mut samples = Samples::new(VmType::Kvm);
        tokio::fs::write(&log.path, &stale).await?;
        assert!(log.check(limits, &mut samples, started).await?.is_none());
        tokio::fs::write(&log.path, format!("{stale}\n{NULL_DEREFERENCE}\n")).await?;
        assert!(matches!(
            log.check(limits, &mut samples, started).await?,
            Some(StopReason::Kernel)
        ));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a disposable privileged worker container with a writable private cgroup v2 and alpine:3.22 loaded in Podman's vfs store"]
    async fn real_delegated_podman() -> Result<()> {
        let mut args = std::env::args_os();
        if let Some(case) = std::env::var_os(CASE) {
            // Passed via env separately from the arguments understood by libtest.
            let root =
                Path::new(&std::env::var_os("OBSR_TEST_PODMAN_ROOT").context("test slot root")?)
                    .to_owned();
            return real_podman_case(case.as_os_str(), &root).await;
        }
        let exe = args.next().context("test executable")?;
        let work = tempfile::tempdir()?;
        use rustix::mount::{
            MountPropagationFlags, UnmountFlags, mount_bind, mount_change, unmount,
        };
        mount_bind(work.path(), work.path())?;
        mount_change(work.path(), MountPropagationFlags::SHARED)?;
        let groups = Cgroups::setup(VmType::Podman, work.path()).await?;
        assert!(
            std::fs::read_dir(work.path())?.next().is_none(),
            "namespace probe left a mounted root"
        );
        let fixture = work.path().join("obs-build");
        std::fs::write(
            &fixture,
            include_bytes!("../../tests/fixtures/podman-obs-build"),
        )?;
        std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o700))?;
        let delegated = groups.create(1, None, None)?;
        for case in ["builds", "leave-stale", "restart"] {
            run_test_child(&exe, delegated.path(), work.path(), case).await?;
        }
        delegated.cleanup(Duration::from_secs(1)).await?;

        let partial = groups.create(2, None, None)?;
        let path = partial.path().join("tool");
        // Expose only cpu and memory to the child, without weakening the
        // current worker/test harness's own delegation.
        std::fs::write(
            partial.path().join("cgroup.subtree_control"),
            "+cpu +memory",
        )?;
        run_test_child(&exe, &path, work.path(), "missing-pids").await?;
        partial.cleanup(Duration::from_secs(1)).await?;
        unmount(work.path(), UnmountFlags::DETACH | UnmountFlags::NOFOLLOW)?;
        Ok(())
    }

    async fn run_test_child(exe: &OsStr, group: &Path, root: &Path, case: &str) -> Result<()> {
        let status = Command::new("/bin/sh")
            .args([
                "-ec",
                r#"group=$1; shift
                   if [ -d "$group/obsr-supervisor" ]; then group="$group/obsr-supervisor"; fi
                   printf '%s\n' "$$" > "$group/cgroup.procs"
                   exec "$@""#,
                "delegated-test",
            ])
            .arg(group)
            .arg(exe)
            .args(["--ignored", "--exact", REAL_TEST, "--nocapture"])
            .env(CASE, case)
            .env("OBSR_TEST_PODMAN_ROOT", root)
            .status()
            .await?;
        ensure!(status.success(), "delegated Podman test case {case} failed");
        Ok(())
    }

    async fn real_podman_case(case: &OsStr, work: &Path) -> Result<()> {
        if case == "missing-pids" {
            let error = Cgroups::setup(VmType::Podman, work)
                .await
                .expect_err("pids is not delegated");
            assert!(
                format!("{error:#}").contains("missing pids controller"),
                "{error:#}"
            );
            return Ok(());
        }
        let groups = Cgroups::setup(VmType::Podman, work).await?;
        let cfg = config(work, &work.join("obs-build"), Duration::from_secs(4))?;
        if case == "builds" {
            for (slot, workload) in [(3, "oom"), (4, "cpu"), (5, "cancel")] {
                let root = work.join(slot.to_string());
                std::fs::create_dir(&root)?;
                let group = groups.create(slot, Some(500), Some(96 * MIB))?;
                let recipe = PodmanRecipe::new(&root, "test")?;
                let argv = [
                    cfg.build.obs_build()?.as_os_str().to_owned(),
                    workload.into(),
                    recipe.as_str().into(),
                ];
                let (cancel, stop) = watch::channel(CancelMode::Unspecified);
                let (_tx, sysrq) = mpsc::channel(1);
                let mut samples = Samples::new(VmType::Podman);
                let info = BuildInfo::default();
                let build = run(
                    &cfg,
                    &root,
                    &info,
                    Launch {
                        argv: &argv,
                        podman: Some(&recipe),
                        group: Some(&group),
                    },
                    stop,
                    sysrq,
                    &mut samples,
                );
                let end = if workload == "cancel" {
                    let wait_ready = async {
                        loop {
                            if tokio::fs::read_to_string(root.join(LOGFILE))
                                .await
                                .is_ok_and(|text| text.lines().any(|line| line == "ready"))
                            {
                                break;
                            }
                            time::sleep(Duration::from_millis(25)).await;
                        }
                        cancel.send(CancelMode::Kill)?;
                        Result::<()>::Ok(())
                    };
                    let (end, ()) = time::timeout(Duration::from_secs(15), async {
                        tokio::try_join!(build, wait_ready)
                    })
                    .await??;
                    end
                } else {
                    time::timeout(Duration::from_secs(15), build).await??
                };
                vm::detach_mounts(&root).await?;
                assert!(
                    groups.job(slot)?.is_none(),
                    "cgroup remains after {workload}"
                );
                assert_container_removed(&recipe).await?;
                if workload == "cancel" {
                    assert!(matches!(end, End::Stopped(JobOutcome::Failed)));
                    continue;
                }
                let log = std::fs::read_to_string(root.join(LOGFILE)).unwrap_or_default();
                assert!(
                    matches!(end, End::Exited { code: Some(0), .. }),
                    "{workload}: {log}"
                );
                let telemetry = samples.finish(&ObsStatistics::default());
                if workload == "oom" {
                    assert!(
                        telemetry.oom_kills.is_some_and(|count| count >= 1),
                        "{telemetry:?}"
                    );
                } else {
                    // Two runnable tasks for three seconds, at half a CPU, plus
                    // startup overhead. An unenforced container exceeds this.
                    assert!(
                        telemetry
                            .setup_cpu_ms
                            .is_some_and(|ms| (1000..2600).contains(&ms)),
                        "{telemetry:?}"
                    );
                }
            }
        } else if case == "leave-stale" {
            let root = work.join("19");
            std::fs::create_dir(&root)?;
            let group = groups.create(19, Some(500), Some(96 * MIB))?;
            let recipe = PodmanRecipe::new(&root, "test")?;
            let prefix = group.launcher(&root)?;
            let config = group
                .podman_config(&root)?
                .context("missing Podman config")?;
            let status = command(&prefix[0], &root)
                .args(&prefix[1..])
                .arg(cfg.build.obs_build()?)
                .args(["stale", recipe.as_str()])
                .env("CONTAINERS_CONF_OVERRIDE", config.path())
                .status()
                .await?;
            ensure!(
                status.success() && group.populated()?,
                "stale container did not start"
            );
        } else if case == "restart" {
            let root = work.join("19");
            let recipe = PodmanRecipe::new(&root, "test")?;
            let group = groups.job(19)?.context("stale cgroup missing on restart")?;
            assert!(group.populated()?);
            kill_stale(&cfg, &root, Some(&recipe), Some(&group)).await?;
            vm::detach_mounts(&root).await?;
            groups.cleanup(19, cfg.build.kill_grace).await?;
            assert!(groups.job(19)?.is_none());
            assert_container_removed(&recipe).await?;
        } else {
            anyhow::bail!("unexpected test case {case:?}");
        }
        Ok(())
    }

    async fn assert_container_removed(recipe: &PodmanRecipe) -> Result<()> {
        let status = Command::new("podman")
            .args([
                "--storage-driver=vfs",
                "container",
                "exists",
                &podman_name(recipe),
            ])
            .status()
            .await?;
        assert_eq!(
            status.code(),
            Some(1),
            "container remains: {}",
            recipe.as_str()
        );
        Ok(())
    }

    fn config(root: &Path, obs_build: &Path, grace: Duration) -> Result<WorkerConfig> {
        let mut cfg: WorkerConfig = serde_saphyr::from_str_with_options(
            r#"
worker: {pool: test}
gateway: {url: 'https://gateway.example'}
oidc: {issuer: 'https://idp.example', client_id: test, client_secret_file: /unused}
storage: {trusted_origins: ['https://storage.example']}
build: {obs_build: /bin/true, root_dir: /unused, vm_type: podman, kill_grace: '50ms'}
cache: {dir: /unused}
"#,
            serde_saphyr::options! { strict_booleans: true, },
        )?;
        cfg.build.obs_build = Some(obs_build.to_owned());
        cfg.build.root_dir = root.to_owned();
        cfg.build.kill_grace = grace;
        Ok(cfg)
    }

    async fn run_shell(root: &Path, args: &[&str]) -> Result<End> {
        let cfg = config(root, Path::new("/bin/true"), Duration::from_millis(50))?;
        let argv = ["/bin/sh", "-c"]
            .into_iter()
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
        let (_stop, stop) = watch::channel(CancelMode::Unspecified);
        let (_sysrq, sysrq) = mpsc::channel(1);
        let mut samples = Samples::new(cfg.build.vm_type);
        time::timeout(
            Duration::from_secs(2),
            run(
                &cfg,
                root,
                &BuildInfo::default(),
                Launch {
                    argv: &argv,
                    podman: None,
                    group: None,
                },
                stop,
                sysrq,
                &mut samples,
            ),
        )
        .await?
    }
}
