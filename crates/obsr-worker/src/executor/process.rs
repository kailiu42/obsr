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

use crate::config::WorkerConfig;

use super::VmType;
use super::args;
use super::vm::PodmanRecipe;

const LOGFILE: &str = ".build.log";
const LOG_POLL: Duration = Duration::from_millis(250);
const LOG_TAIL: usize = 10_240;

pub(super) enum End {
    Exited {
        code: Option<i32>,
        kernel: bool,
        package_error: bool,
    },
    Stopped(JobOutcome),
    Unreaped,
}

enum Completion {
    Exited,
    Stopped(JobOutcome),
    Unreaped,
}

pub(super) async fn run(
    cfg: &WorkerConfig,
    root: &Path,
    info: &BuildInfo,
    argv: &[OsString],
    podman: Option<&PodmanRecipe>,
    stop: watch::Receiver<CancelMode>,
    sysrq: mpsc::Receiver<String>,
) -> Result<End> {
    let mode = *stop.borrow();
    if mode != CancelMode::Unspecified {
        return Ok(End::Stopped(cancelled(mode)));
    }

    let (program, args) = argv.split_first().context("empty obs-build command")?;
    let mut command = command(program, root);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
    let capture = async { tokio::try_join!(capture_tail(stdout), capture_tail(stderr)) };
    tokio::pin!(capture);
    let mut output = None;
    let completion = {
        let monitor = supervise(cfg, root, info, podman, &mut child, stop, sysrq);
        tokio::pin!(monitor);
        tokio::select! {
            end = &mut monitor => end,
            captured = &mut capture => {
                output = Some(captured);
                monitor.await
            }
        }
    }?;
    match completion {
        Completion::Stopped(outcome) => return Ok(End::Stopped(outcome)),
        Completion::Unreaped => return Ok(End::Unreaped),
        Completion::Exited => {}
    }
    let output = match output {
        Some(captured) => captured,
        None => match time::timeout(cfg.build.kill_grace, capture).await {
            Ok(captured) => captured,
            Err(_) => {
                child.kill_and_wait().await?;
                note(root, "obs-build exited but left its output pipes open").await?;
                return Ok(End::Unreaped);
            }
        },
    }
    .context("reading obs-build diagnostics")?;

    let code = child.kill_and_wait().await?.code();
    let path = root.join(LOGFILE);
    let mut log = read_log(&path)?;
    if log.as_ref().is_none_or(|(_, meta)| meta.len() == 0) {
        let (stdout, stderr) = output;
        if !stdout.is_empty() || !stderr.is_empty() {
            let (mut writable, _) =
                log_file(&path, OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE)?;
            writable.write_all(&stdout).await?;
            writable.write_all(&stderr).await?;
            writable.flush().await?;
            log = read_log(&path)?;
        }
    }
    let mut kernel = false;
    let mut package_error = false;
    if let Some((file, meta)) = log {
        let limits = Limits::new(cfg, info);
        let tail = read_tail(file, meta.len()).await?;
        kernel = kernel_fault(&tail);
        package_error = matches!(code, Some(3 | 4)) && package_fault(&tail);
        if limits.size_exceeded(meta.len()) {
            truncate(root, limits.size).await?;
            if !matches!(code, Some(3 | 4)) && !kernel {
                return Ok(End::Stopped(JobOutcome::Failed));
            }
        }
    }
    Ok(End::Exited {
        code,
        kernel,
        package_error,
    })
}

async fn supervise(
    cfg: &WorkerConfig,
    root: &Path,
    info: &BuildInfo,
    podman: Option<&PodmanRecipe>,
    child: &mut Group,
    mut stop: watch::Receiver<CancelMode>,
    mut sysrq: mpsc::Receiver<String>,
) -> Result<Completion> {
    let limits = Limits::new(cfg, info);
    let mut poll = time::interval(LOG_POLL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let timeout = time::sleep(cfg.build.timeout);
    tokio::pin!(timeout);
    let mut log = LogWatch::new(root);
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
                match log.check(limits).await {
                    Ok(Some(reason)) => break reason,
                    Ok(None) => {}
                    Err(error) => break StopReason::Monitor(error),
                }
            }
            key = sysrq.recv(), if sysrq_open && sysrq_child.is_none() => {
                match key {
                    Some(_) if !supports_sysrq => tracing::debug!("isolation backend does not support sysrq"),
                    Some(key) if valid_sysrq(&key) => {
                        let mut cmd = control(cfg, root, podman);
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

    if let Err(error) = stop_build(cfg, root, podman, child).await {
        note(root, &format!("could not reap obs-build: {error:#}")).await?;
        return Ok(Completion::Unreaped);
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

fn cancelled(mode: CancelMode) -> JobOutcome {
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
) -> Result<()> {
    if cfg.build.vm_type == VmType::Podman && podman.is_none() {
        // No valid persisted name means this slot never launched a container.
        return Ok(());
    }
    kill(cfg, root, podman, cfg.build.kill_grace).await
}

async fn stop_build(
    cfg: &WorkerConfig,
    root: &Path,
    podman: Option<&PodmanRecipe>,
    child: &mut Group,
) -> Result<()> {
    let grace = cfg.build.kill_grace;
    let start = Instant::now();
    match kill(cfg, root, podman, grace).await {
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
    Ok(())
}

async fn kill(
    cfg: &WorkerConfig,
    root: &Path,
    podman: Option<&PodmanRecipe>,
    grace: Duration,
) -> Result<()> {
    let mut cmd = control(cfg, root, podman);
    cmd.arg("--kill");
    let mut child = Group::spawn(&mut cmd).context("launching obs-build --kill")?;
    let status = child.wait_bounded(grace).await?;
    ensure!(status.success(), "obs-build --kill exited with {status}");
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

fn control(cfg: &WorkerConfig, root: &Path, podman: Option<&PodmanRecipe>) -> Command {
    let mut cmd = command(cfg.build.obs_build.as_os_str(), &cfg.build.root_dir);
    cmd.args(args::root_args(cfg, root));
    if let Some(recipe) = podman {
        // obs-build handles --kill before consuming positional recipe arguments.
        cmd.env("RECIPEFILE", recipe.as_str());
    }
    cmd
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

    async fn exited(&mut self) -> Result<()> {
        // Observe exit without reaping. The leader's PID cannot be recycled
        // until wait(), so the subsequent process-group signal is not racy.
        let pid = self.group.0.context("process group already stopped")?;
        let flags = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        while waitid(WaitId::Pid(pid), flags)?.is_none() {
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
}

impl LogWatch {
    fn new(root: &Path) -> Self {
        Self {
            path: root.join(LOGFILE),
            seen: None,
            last_write: Instant::now(),
        }
    }

    async fn check(&mut self, limits: Limits) -> Result<Option<StopReason>> {
        if let Some((file, meta)) = read_log(&self.path)? {
            let len = meta.len();
            if limits.size_exceeded(len) {
                return Ok(Some(StopReason::Size));
            }
            let fingerprint = (meta.ino(), len, meta.modified()?);
            if self.seen != Some(fingerprint) {
                self.seen = Some(fingerprint);
                self.last_write = Instant::now();
                let tail = read_tail(file, len).await?;
                if kernel_fault(&tail) {
                    return Ok(Some(StopReason::Kernel));
                }
            }
        }
        if self.last_write.elapsed() >= limits.idle {
            return Ok(Some(StopReason::Idle));
        }
        Ok(None)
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

async fn read_tail(mut file: File, len: u64) -> Result<Vec<u8>> {
    let start = len.saturating_sub(LOG_TAIL as u64);
    file.seek(SeekFrom::Start(start)).await?;
    let mut tail = Vec::with_capacity((len - start) as usize);
    file.take(LOG_TAIL as u64).read_to_end(&mut tail).await?;
    Ok(tail)
}

async fn capture_tail(mut pipe: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut tail = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            return Ok(tail);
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

fn package_fault(tail: &[u8]) -> bool {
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
    use super::*;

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
        time::timeout(short, capture_tail(stdout)).await??;
        Ok(())
    }
}
