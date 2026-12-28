//! Rootless Podman backend for the pinned Yocto runner.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_proto::worker::v1::{CancelMode, JobOutcome, ResourceGrant, ResourceTelemetry};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::{
    cgroup::{self, JobCgroup},
    slot::DrainCause,
};

use super::{BackendCleanup, Mount, Run, RunResult, valid_digest, workspace};

const LOGFILE: &str = ".build.log";
const MAX_STDOUT: usize = 8 * 1024 * 1024;
const CONTROL_LIMIT: Duration = Duration::from_secs(30);
const DISK_INTERVAL: Duration = Duration::from_secs(1);
const SLOT_LABEL: &str = "io.obsr.yocto.worker";
const CONTAINER_UID: &str = "1000:1000";

#[derive(Debug)]
pub(crate) struct Podman {
    // Launch by immutable local image ID, not the mutable service-configured tag.
    image_id: String,
    hooks_dir: PathBuf,
}

impl Podman {
    pub(crate) async fn preflight(image: &str, digest: &str, hooks_dir: &Path) -> Result<Self> {
        ensure!(valid_digest(digest), "invalid executor manifest digest");
        let uid = rustix::process::geteuid();
        ensure!(!uid.is_root(), "Yocto Podman worker must not run as root");
        let hooks =
            fs::symlink_metadata(hooks_dir).context("inspecting Yocto OCI hooks directory")?;
        ensure!(
            hooks.is_dir() && hooks.uid() == uid.as_raw() && hooks.mode() & 0o022 == 0,
            "Yocto OCI hooks directory must be worker-owned and not writable by others"
        );
        ensure!(
            fs::read_dir(hooks_dir)?.next().is_none(),
            "Yocto OCI hooks directory must be empty"
        );
        let info = control_output(
            command().args([
                "info",
                "--format={{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}",
            ]),
            "inspect the local engine",
        )
        .await?;
        ensure!(
            info.trim() == "true v2",
            "Yocto requires rootless Podman and cgroup v2"
        );
        let inspect = control_output(
            command().args([
                "image",
                "inspect",
                "--format={{.Digest}} {{.Id}}",
                "--",
                image,
            ]),
            "inspect the local executor image",
        )
        .await?;
        let (manifest, id) = inspect
            .trim()
            .split_once(' ')
            .context("invalid Podman image inspection")?;
        ensure!(
            manifest == digest,
            "local Yocto executor manifest digest does not match configuration"
        );
        let image_id = if id.starts_with("sha256:") {
            id.to_owned()
        } else {
            format!("sha256:{id}")
        };
        ensure!(valid_digest(&image_id), "invalid local executor image ID");
        Ok(Self {
            image_id,
            hooks_dir: hooks_dir.canonicalize()?,
        })
    }

    /// Clear only this worker's containers, including slots no longer configured.
    pub(crate) async fn cleanup_worker(worker: &str, grace: Duration) -> Result<()> {
        ensure!(
            !rustix::process::geteuid().is_root(),
            "Yocto Podman worker must not run as root"
        );
        let key = worker_key(worker);
        let prefix = format!("obsr-yocto-{key}-");
        let list = control_output(
            command().args([
                "ps",
                "--all",
                "--filter",
                &format!("label={SLOT_LABEL}={key}"),
                "--format={{.Names}}",
            ]),
            "enumerate stale Yocto containers",
        )
        .await?;
        for name in list.lines() {
            let Some(slot) = name.strip_prefix(&prefix) else {
                continue;
            };
            if slot
                .parse::<u32>()
                .is_ok_and(|index| index.to_string() == slot)
            {
                stop_and_remove(name, grace).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn run(
        &self,
        spec: Run<'_>,
        mut stop: watch::Receiver<CancelMode>,
    ) -> Result<RunResult> {
        let charged = spec
            .grant
            .charged
            .as_ref()
            .context("missing Yocto resource grant")?;
        let cgroup_parent = cgroup_parent(spec.group)?;
        let worker = worker_key(spec.worker);
        let name = format!("obsr-yocto-{worker}-{}", spec.slot);
        let args = self.create_args(
            spec.mounts,
            spec.grant,
            &name,
            &worker,
            &cgroup_parent,
            spec.build_timeout,
        )?;
        let (log, log_budget) = open_log(&spec)?;
        let mut stats = ResourceTelemetry::default();
        let instant = Instant::now();
        let deadline = instant + spec.build_timeout;
        if let Some(mode) = cancel_mode(&stop) {
            return Ok(finish(End::Cancelled(mode), stats));
        }
        // Create separately from start so an interrupted attach cannot race a
        // cleanup against a not-yet-created running container.
        let mut create = self.sandbox_command();
        create.args(args);
        let result = match control_output(&mut create, "create the Yocto container").await {
            Err(error) => Err(error),
            Ok(_) => match cancel_mode(&stop) {
                Some(mode) => Ok(End::Cancelled(mode)),
                None if Instant::now() >= deadline => Ok(End::Timeout),
                None => {
                    self.supervise(
                        &spec,
                        &name,
                        &mut stop,
                        deadline,
                        (log, log_budget),
                        &mut stats,
                    )
                    .await
                }
            },
        };
        let cleanup = stop_and_remove(&name, spec.kill_grace).await;
        stats.main_wall_ms = u64::try_from(instant.elapsed().as_millis()).ok();
        stats.main_cpu_ms =
            control_stat(spec.group, "cpu.stat", "usage_usec").map(|usec| usec / 1000);
        stats.memory_peak_bytes = fs::read_to_string(spec.group.path().join("memory.peak"))
            .ok()
            .and_then(|text| text.trim().parse().ok());
        stats.oom_kills = control_stat(spec.group, "memory.events", "oom_kill")
            .and_then(|count| count.try_into().ok());
        cleanup.context(BackendCleanup)?;
        let mut end = result?;
        if matches!(end, End::Exited(..))
            && let Some(mode) = cancel_mode(&stop)
        {
            end = End::Cancelled(mode);
        }
        if matches!(end, End::Exited(..)) {
            // Catch short builds and allocations after the last periodic sample.
            let mut scan = DiskScan::start(spec.workspace);
            let result = tokio::select! {
                biased;
                mode = cancelled(&mut stop) => return Ok(finish(End::Cancelled(mode), stats)),
                result = time::timeout(CONTROL_LIMIT, &mut scan.task) => result??,
            };
            if let Some(limit) = sample_result(result, charged.disk_bytes, &mut stats)? {
                end = limit;
            } else if !workspace::reserve_available(
                spec.workspace,
                spec.reserve_bytes,
                spec.reserve_inodes,
            )? {
                end = End::HostReserve;
            }
        }
        Ok(finish(end, stats))
    }

    fn create_args(
        &self,
        mounts: &[Mount],
        grant: &ResourceGrant,
        name: &str,
        worker_key: &str,
        cgroup_parent: &Path,
        timeout: Duration,
    ) -> Result<Vec<OsString>> {
        let charged = grant
            .charged
            .as_ref()
            .context("missing Yocto resource grant")?;
        ensure!(
            grant.cpu_limit_millis > 0 && charged.memory_bytes > 0 && charged.disk_bytes > 0,
            "invalid Yocto resource grant"
        );
        let memory = charged.memory_bytes.to_string();
        let cpu = grant.cpu_limit_millis;
        let mut args: Vec<OsString> = [
            "create",
            "--interactive",
            "--pull=never",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--image-volume=ignore",
            "--pid=private",
            "--ipc=private",
            "--uts=private",
            "--cgroupns=private",
            "--cgroups=enabled",
            "--userns=keep-id:uid=1000,gid=1000",
            "--user",
            CONTAINER_UID,
            "--http-proxy=false",
            "--env-host=false",
            "--unsetenv-all",
            "--env=HOME=/obsr/work",
            "--env=LANG=en_US.UTF-8",
            "--env=PYTHONDONTWRITEBYTECODE=1",
            "--env=PYTHONUNBUFFERED=1",
            "--env=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "--log-driver=none",
            "--no-healthcheck",
            "--restart=no",
            "--sdnotify=ignore",
            "--timeout",
            &whole_seconds_rounded_up(timeout).to_string(),
            "--entrypoint=/usr/bin/python3",
            "--name",
            name,
            "--label",
            &format!("{SLOT_LABEL}={worker_key}"),
            "--memory",
            &memory,
            "--memory-swap",
            &memory,
            "--cpus",
            &format!("{}.{:03}", cpu / 1000, cpu % 1000),
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        args.extend(["--cgroup-parent".into(), cgroup_parent.as_os_str().into()]);
        let mut destinations = HashSet::new();
        for mount in mounts {
            let source = mount_path(&mount.source)?;
            let destination = mount_path(&mount.destination)?;
            ensure!(
                mount.destination.starts_with("/obsr") && mount.destination != Path::new("/obsr"),
                "mount destination must be below /obsr"
            );
            ensure!(
                destinations.insert(mount.destination.as_path()),
                "duplicate Yocto mount destination"
            );
            args.extend([
                "--mount".into(),
                format!("type=bind,src={source},dst={destination},readonly={},bind-propagation=rprivate,bind-nonrecursive,nosuid,nodev", mount.readonly).into(),
            ]);
        }
        args.extend([
            "--".into(),
            self.image_id.as_str().into(),
            "/opt/obsr/runner/main.py".into(),
            "build".into(),
        ]);
        Ok(args)
    }

    fn sandbox_command(&self) -> Command {
        let mut cmd = command();
        cmd.arg("--hooks-dir").arg(&self.hooks_dir);
        cmd
    }

    async fn supervise(
        &self,
        spec: &Run<'_>,
        name: &str,
        stop: &mut watch::Receiver<CancelMode>,
        deadline: Instant,
        log: (fs::File, u64),
        stats: &mut ResourceTelemetry,
    ) -> Result<End> {
        let mut child = self
            .sandbox_command()
            .args([
                "start",
                "--attach",
                "--interactive",
                "--sig-proxy=false",
                "--",
                name,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting the Yocto container")?;
        let charged = spec
            .grant
            .charged
            .as_ref()
            .context("missing Yocto resource grant")?;
        let run = attached(&mut child, spec.request, log.0, log.1);
        let samples = monitor_disk(spec, charged.disk_bytes, stats);
        tokio::pin!(run, samples);
        // Exiting this scope closes the attach pipes and kills only the Podman
        // CLI if still running. The caller always stops and removes the container.
        tokio::select! {
            biased;
            mode = cancelled(stop) => Ok(End::Cancelled(mode)),
            () = time::sleep_until(deadline) => Ok(End::Timeout),
            disk = &mut samples => disk,
            result = &mut run => match result {
                Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(End::StdoutLimit),
                other => other.context("handling Yocto container I/O"),
            },
        }
    }
}

fn mount_path(path: &Path) -> Result<&str> {
    let text = path.to_str().context("non-UTF-8 Yocto mount path")?;
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            && !text.contains([',', '"', '\n', '\r', '\0']),
        "invalid Yocto mount path"
    );
    Ok(text)
}

fn worker_key(worker: &str) -> String {
    hex::encode(Sha256::digest(worker.as_bytes()))
}

fn command() -> Command {
    let mut cmd = Command::new("/usr/bin/podman");
    cmd.args([
        "--remote=false",
        "--cgroup-manager=cgroupfs",
        "--default-mounts-file=/dev/null",
    ])
    .env_clear()
    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    .env("CONTAINERS_CONF", "/dev/null")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    // Podman needs these host paths to find the worker user's local runtime
    // and images. No bearer token, proxy, or container-environment controls.
    for name in [
        "HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd
}

fn cgroup_parent(group: &JobCgroup) -> Result<PathBuf> {
    // JobCgroup::path is a filesystem path. Podman takes a hierarchy path,
    // even when a non-root subtree of cgroup2 is mounted at /sys/fs/cgroup.
    let current = cgroup::current_path()?;
    let base = current.parent().context("missing worker cgroup parent")?;
    let hierarchy = fs::read_to_string("/proc/self/cgroup")?;
    let supervisor = hierarchy
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("missing unified cgroup membership")?;
    ensure!(
        current.file_name() == Path::new(supervisor).file_name(),
        "inconsistent worker cgroup path"
    );
    let hierarchy_base = Path::new(supervisor)
        .parent()
        .context("missing delegated cgroup")?;
    Ok(hierarchy_base.join(group.path().strip_prefix(base)?))
}

async fn control_output(cmd: &mut Command, operation: &str) -> Result<String> {
    time::timeout(CONTROL_LIMIT, async {
        let mut child = cmd
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("could not {operation}"))?;
        let stdout = child
            .stdout
            .take()
            .context("missing Podman control stdout")?;
        let (status, bytes) = tokio::try_join!(child.wait(), read_stdout(stdout))?;
        ensure!(status.success(), "Podman could not {operation}: {status}");
        Ok(String::from_utf8(bytes)?)
    })
    .await
    .with_context(|| format!("timed out waiting for Podman to {operation}"))?
}

async fn stop_and_remove(name: &str, grace: Duration) -> Result<()> {
    let seconds = whole_seconds_rounded_up(grace);
    let mut stop = command();
    stop.args([
        "stop",
        "--ignore",
        "--time",
        &seconds.to_string(),
        "--",
        name,
    ]);
    let stopped = time::timeout(grace.saturating_add(CONTROL_LIMIT), stop.status()).await;
    if !matches!(stopped, Ok(Ok(status)) if status.success()) {
        tracing::warn!(
            container = name,
            "Yocto container did not stop cleanly; forcing removal"
        );
    }
    // Attempt removal even if stop failed. The worker must not reuse a slot
    // unless Podman has confirmed that the named container is gone.
    control_output(
        command().args(["rm", "--force", "--ignore", "--time=0", "--", name]),
        "remove the Yocto container",
    )
    .await?;
    Ok(())
}

fn whole_seconds_rounded_up(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() != 0))
}

async fn attached(child: &mut Child, request: &[u8], log: fs::File, limit: u64) -> io::Result<End> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing Podman stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing Podman stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing Podman stderr"))?;
    let send = async move {
        // If the container exits before reading stdin, let its exit status and
        // captured stderr tell us why, rather than abandoning the other pipes.
        match stdin.write_all(request).await {
            Ok(()) => stdin.shutdown().await,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(error),
        }
    };
    let (status, stdout, (), ()) = tokio::try_join!(
        child.wait(),
        read_stdout(stdout),
        stream_log(stderr, log, limit),
        send,
    )?;
    Ok(End::Exited(status, stdout))
}

async fn read_stdout(mut pipe: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            return Ok(output);
        }
        let needed = output.len() + count;
        if needed > MAX_STDOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Yocto stdout exceeds 8 MiB",
            ));
        }
        if needed > output.capacity() {
            let capacity = needed.max((output.capacity() * 2).min(MAX_STDOUT));
            output.reserve_exact(capacity - output.len());
        }
        output.extend_from_slice(&buffer[..count]);
    }
}

pub(super) fn open_log(spec: &Run<'_>) -> Result<(fs::File, u64)> {
    let log = fs::File::from(
        openat2(
            CWD,
            spec.root.join(LOGFILE),
            OFlags::WRONLY | OFlags::APPEND | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .context("opening the private Yocto build log")?,
    );
    let metadata = log.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "Yocto build log must be a private regular file"
    );
    Ok((log, spec.log_limit.saturating_sub(metadata.len())))
}

pub(super) async fn stream_log(
    mut pipe: impl AsyncRead + Unpin,
    file: fs::File,
    mut limit: u64,
) -> io::Result<()> {
    let mut file = tokio::fs::File::from_std(file);
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            return file.flush().await;
        }
        let write = count.min(usize::try_from(limit).unwrap_or(usize::MAX));
        if write != 0 {
            file.write_all(&buffer[..write]).await?;
            file.flush().await?;
            limit -= write as u64;
        }
    }
}

pub(super) fn cancel_mode(stop: &watch::Receiver<CancelMode>) -> Option<CancelMode> {
    let mode = *stop.borrow();
    (mode != CancelMode::Unspecified).then_some(mode)
}

pub(super) async fn cancelled(stop: &mut watch::Receiver<CancelMode>) -> CancelMode {
    loop {
        if let Some(mode) = cancel_mode(stop) {
            return mode;
        }
        if stop.changed().await.is_err() {
            return CancelMode::Discard;
        }
    }
}

pub(super) async fn monitor_disk(
    spec: &Run<'_>,
    disk_limit: u64,
    stats: &mut ResourceTelemetry,
) -> Result<End> {
    let mut ticks = time::interval(DISK_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut scan: Option<DiskScan> = None;
    stats.sample_interval_ms = Some(DISK_INTERVAL.as_millis() as u32);
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                if !workspace::reserve_available(spec.workspace, spec.reserve_bytes, spec.reserve_inodes)? {
                    return Ok(End::HostReserve);
                }
                if scan.is_none() {
                    scan = Some(DiskScan::start(spec.workspace));
                }
            }
            bytes = async {
                match scan.as_mut() {
                    Some(scan) => (&mut scan.task).await,
                    None => std::future::pending().await,
                }
            } => {
                scan = None;
                if let Some(limit) = sample_result(bytes?, disk_limit, stats)? {
                    return Ok(limit);
                }
            }
        }
    }
}

struct DiskScan {
    task: tokio::task::JoinHandle<Result<u64>>,
    cancel: Arc<AtomicBool>,
}

impl DiskScan {
    fn start(root: &Path) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let root = root.to_owned();
        let task = tokio::task::spawn_blocking(move || workspace::usage_until(&root, &flag));
        Self { task, cancel }
    }
}

impl Drop for DiskScan {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn sample_result(
    result: Result<u64>,
    disk_limit: u64,
    stats: &mut ResourceTelemetry,
) -> Result<Option<End>> {
    let bytes = match result {
        Ok(bytes) => bytes,
        Err(error)
            if matches!(
                error.downcast_ref::<Errno>().copied(),
                Some(Errno::ACCESS | Errno::OVERFLOW)
            ) =>
        {
            // Runner-controlled permissions or directory depth prevent reliable
            // accounting. Fail this build, but do not drain a healthy host.
            return Ok(Some(End::UnaccountableWorkspace));
        }
        Err(error) => return Err(error),
    };
    stats.disk_peak_bytes = stats.disk_peak_bytes.max(Some(bytes));
    stats.sample_count = Some(stats.sample_count.unwrap_or_default().saturating_add(1));
    Ok((bytes > disk_limit).then_some(End::DiskLimit))
}

pub(super) fn control_stat(group: &JobCgroup, file: &str, field: &str) -> Option<u64> {
    fs::read_to_string(group.path().join(file))
        .ok()?
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == field).then_some(value)?.parse().ok()
        })
}

pub(super) enum End {
    Exited(ExitStatus, Vec<u8>),
    Guest(u8, Vec<u8>),
    InvalidGuestResult,
    Cancelled(CancelMode),
    Timeout,
    StdoutLimit,
    DiskLimit,
    UnaccountableWorkspace,
    HostReserve,
}

pub(super) fn finish(end: End, mut telemetry: ResourceTelemetry) -> RunResult {
    let cancelled = matches!(end, End::Cancelled(_));
    let (outcome, stdout, drain) = match end {
        End::Exited(status, stdout) if status.success() => (JobOutcome::Succeeded, stdout, None),
        End::Exited(status, _) if matches!(status.code(), Some(125..=127)) => (
            JobOutcome::Badhost,
            Vec::new(),
            Some(DrainCause::with_error(
                "yocto_podman_exit",
                anyhow::anyhow!("Yocto Podman exited with {status}"),
            )),
        ),
        End::Exited(_, stdout) => (JobOutcome::Failed, stdout, None),
        End::Guest(0, stdout) => (JobOutcome::Succeeded, stdout, None),
        End::Guest(_, stdout) => (JobOutcome::Failed, stdout, None),
        End::Cancelled(CancelMode::Kill)
        | End::Timeout
        | End::StdoutLimit
        | End::InvalidGuestResult
        | End::UnaccountableWorkspace => (JobOutcome::Failed, Vec::new(), None),
        End::Cancelled(mode) => (
            JobOutcome::Badhost,
            Vec::new(),
            Some(DrainCause::with_error(
                "yocto_cancelled",
                anyhow::anyhow!("Yocto backend cancelled with {mode:?}"),
            )),
        ),
        End::DiskLimit => {
            telemetry.disk_evictions = Some(1);
            (JobOutcome::Failed, Vec::new(), None)
        }
        End::HostReserve => {
            telemetry.disk_evictions = Some(1);
            (
                JobOutcome::Badhost,
                Vec::new(),
                Some(DrainCause::new("yocto_host_reserve")),
            )
        }
    };
    RunResult {
        outcome,
        stdout,
        telemetry,
        cancelled,
        drain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::ResourceVector;

    fn backend() -> Podman {
        Podman {
            image_id: format!("sha256:{}", "a1".repeat(32)),
            hooks_dir: "/private/hooks".into(),
        }
    }

    fn grant() -> ResourceGrant {
        ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 1000,
                memory_bytes: 1 << 30,
                disk_bytes: 1 << 30,
            }),
            jobs: 2,
            cpu_limit_millis: 1705,
        }
    }

    #[test]
    fn launch_pins_the_image_and_confines_runner_io() -> Result<()> {
        let backend = backend();
        let mounts = [
            Mount {
                source: "/private/snapshot".into(),
                destination: "/obsr/layers/base".into(),
                readonly: true,
            },
            Mount {
                source: "/private/slot/work".into(),
                destination: "/obsr/work".into(),
                readonly: false,
            },
        ];
        let argv = backend.create_args(
            &mounts,
            &grant(),
            "obsr-yocto-test-0",
            "test",
            Path::new("/delegated/obsr-jobs/0"),
            Duration::from_millis(1101),
        )?;
        for option in [
            "--network=none",
            "--pull=never",
            "--cap-drop=ALL",
            "--read-only",
            "--userns=keep-id:uid=1000,gid=1000",
            "--http-proxy=false",
            "--env-host=false",
            "--unsetenv-all",
            "--log-driver=none",
        ] {
            assert!(argv.iter().any(|arg| arg == option), "missing {option}");
        }
        for pair in [
            ["--user", "1000:1000"],
            ["--cpus", "1.705"],
            ["--timeout", "2"],
            ["--cgroup-parent", "/delegated/obsr-jobs/0"],
            [
                "--mount",
                "type=bind,src=/private/snapshot,dst=/obsr/layers/base,readonly=true,bind-propagation=rprivate,bind-nonrecursive,nosuid,nodev",
            ],
            [
                "--mount",
                "type=bind,src=/private/slot/work,dst=/obsr/work,readonly=false,bind-propagation=rprivate,bind-nonrecursive,nosuid,nodev",
            ],
        ] {
            assert!(
                argv.windows(2)
                    .any(|args| args[0] == pair[0] && args[1] == pair[1])
            );
        }
        assert!(argv.ends_with(&[
            "--".into(),
            backend.image_id.as_str().into(),
            "/opt/obsr/runner/main.py".into(),
            "build".into(),
        ]));
        let cmd = backend.sandbox_command();
        let std_cmd = cmd.as_std();
        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.ends_with(&["--hooks-dir".as_ref(), "/private/hooks".as_ref()]));
        assert!(args.contains(&"--default-mounts-file=/dev/null".as_ref()));
        assert!(std_cmd.get_envs().all(|(name, _)| {
            [
                "PATH",
                "CONTAINERS_CONF",
                "HOME",
                "XDG_RUNTIME_DIR",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
            ]
            .iter()
            .any(|allowed| name == *allowed)
        }));
        Ok(())
    }

    #[test]
    fn mount_options_cannot_be_injected_through_paths() {
        let backend = backend();
        for (source, destination) in [
            ("/private/source,dst=/etc", "/obsr/work"),
            ("/private/source", "/obsr/work/../../etc"),
            ("/private/source", "/obsr"),
            ("/private/source", "/etc"),
        ] {
            let mounts = [Mount {
                source: source.into(),
                destination: destination.into(),
                readonly: false,
            }];
            assert!(
                backend
                    .create_args(
                        &mounts,
                        &grant(),
                        "name",
                        "worker",
                        Path::new("/job"),
                        Duration::from_secs(1),
                    )
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn stdout_rejects_the_first_byte_over_the_limit() -> Result<()> {
        let boundary = MAX_STDOUT as u64;
        assert_eq!(
            read_stdout(tokio::io::repeat(b'x').take(boundary))
                .await?
                .len(),
            MAX_STDOUT
        );
        assert_eq!(
            read_stdout(tokio::io::repeat(b'x').take(boundary + 1))
                .await
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[tokio::test]
    async fn stderr_is_drained_after_log_cap() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let mut input: &[u8] = b"diagnostic after cap";
        stream_log(&mut input, file.reopen()?, 10).await?;
        assert!(input.is_empty());
        assert_eq!(fs::read(file.path())?, b"diagnostic");
        Ok(())
    }
}
