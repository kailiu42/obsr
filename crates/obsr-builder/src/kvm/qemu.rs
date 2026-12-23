// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::{
            fs::{FileTypeExt as _, OpenOptionsExt as _},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::v1::{Envelope, Outcome, StopReason, envelope::Body};
use rustix::fs::{
    FallocateFlags, MemfdFlags, OFlags, SealFlags, fallocate, fcntl_add_seals, fcntl_getfl,
    memfd_create,
};
use serde_json::json;
use tempfile::TempDir;

use super::{
    Bundle,
    bundle::{BLOCK_DEVICE, CPU, VSOCK_DEVICE},
    vsock::{self, Boot, Lanes, Listeners, SECRET_LEN, Secret},
};
use crate::{
    core::{Budget, ValidatedSpec},
    driver::{self, Cancellation, ReapError, RunRequest, RunResult, Transport},
    local::{LocalMode, LocalStart},
};

const MIB: u64 = 1024 * 1024;
const SECTOR: u64 = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const CANCEL_GRACE: Duration = Duration::from_millis(250);
const PROCESS_POLL: Duration = Duration::from_millis(10);
const MAX_DIAGNOSTIC_BYTES: u64 = 8192;

// setpriv binds process lifetime to the spawning worker thread. The PPID
// check closes the window where the worker died before setpriv could arm it.
// Move the current process, not a child, before QEMU creates any threads.
const ENTER: &str = r#"
[ "$PPID" = "$1" ] || exit 125
if [ -n "$2" ]; then
    printf '%s\n' "$$" > "$2/cgroup.procs" || exit 125
fi
shift 2
exec "$@"
"#;

/// Physical virtual machine allocation backed by the host's admitted resource budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    /// Guest RAM including the signed boot environment, rounded down to whole MiB.
    pub memory_bytes: u64,
    /// Physical root size, including any charged filesystem overhead.
    pub root_bytes: u64,
    /// Maximum number of guest logical CPUs before the project cap.
    pub jobs: u32,
}

impl VmBudget {
    fn enforce(self, spec: Budget, delegated_cpu: bool) -> Result<Self> {
        let memory_bytes = self.memory_bytes / MIB * MIB;
        let root_bytes = self.root_bytes / SECTOR * SECTOR;
        ensure!(
            memory_bytes >= spec.memory_bytes / MIB * MIB
                && root_bytes >= spec.disk_bytes / SECTOR * SECTOR
                && self.jobs >= spec.jobs,
            "physical KVM allocation cannot cover the validated build budget"
        );
        ensure!(
            delegated_cpu || u64::from(spec.jobs) * 1000 <= spec.cpu_limit_millis,
            "KVM CPU ceiling requires a delegated job cgroup"
        );
        ensure!(
            memory_bytes >= MIB && root_bytes >= 8 * MIB,
            "KVM budget is too small"
        );
        Ok(Self {
            memory_bytes,
            root_bytes,
            jobs: spec.jobs,
        })
    }
}

/// Execute one authenticated native KVM build with a whole-vCPU CPU ceiling.
///
/// # Errors
/// Rejects invalid inputs, insufficient or unenforceable resources, unverified
/// protocol results, and failed cleanup (reported as [`ReapError`]).
pub fn execute(
    bundle: &Bundle,
    budget: VmBudget,
    run_dir: &Path,
    request: RunRequest<'_>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    execute_in_cgroup(bundle, budget, run_dir, None, request, events)
}

/// Execute one authenticated native KVM build inside an optional job cgroup.
///
/// `group`, when supplied, is a trusted cgroup v2 directory. Its CPU quota must
/// be configured before calling this function and must not be widened during the run.
/// `run_dir` is a trusted slot directory inaccessible to recipes.
///
/// # Errors
/// Rejects mismatched bundle identities, invalid resources or input, failed
/// authentication, unverified protocol results, and failed cleanup.
pub fn execute_in_cgroup(
    bundle: &Bundle,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    request: RunRequest<'_>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    ensure!(
        request.profile == bundle.profile(),
        "run profile does not match its signed bundle"
    );
    ensure!(
        vsock::valid_run_id(request.run_id),
        "invalid KVM boot run ID"
    );
    if let Some(group) = group {
        ensure!(group.is_absolute(), "job cgroup path must be absolute");
    }
    let cancellation = request.cancellation;
    driver::execute(
        request,
        |objects, spec| launch(bundle, budget, run_dir, group, cancellation, objects, spec),
        events,
    )
}

fn launch<'a>(
    bundle: &Bundle,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    cancellation: &'a Cancellation,
    objects: &File,
    spec: &ValidatedSpec,
) -> Result<Vm<'a>> {
    if let Some(group) = group {
        verify_cpu_quota(group, spec.budget().cpu_limit_millis)?;
    }
    let budget = budget.enforce(spec.budget(), group.is_some())?;
    validate_objects(objects)?;
    let limits = spec
        .spec()
        .limits
        .as_ref()
        .context("missing KVM build limits")?;
    let deadlines = Deadlines::new(
        Duration::from_millis(limits.wall_timeout_ms),
        Duration::from_millis(limits.handshake_timeout_ms),
    )?;
    let directory = tempfile::Builder::new()
        .prefix("native-kvm-")
        .tempdir_in(run_dir)?;
    let scratch = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.path().join("scratch.raw"))?;
    fallocate(&scratch, FallocateFlags::empty(), 0, budget.root_bytes)
        .context("reserve the entire writable KVM disk")?;
    launch_vm(
        bundle,
        budget,
        cancellation,
        Launch {
            group,
            directory: RunDirectory::Scratch(directory),
            objects: Some(objects),
            root: &scratch,
            boot: Boot::Service(spec),
            deadlines,
        },
    )
}

/// Boot an authenticated local VM over the caller's already prepared root inode.
///
/// The caller reserves and locks the exact root capacity before launching. For
/// Install, the inode must be new and zeroed; other modes preserve its contents.
/// The launcher never assumes ownership of the root path.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit local boot inputs and deadlines"
)]
pub(crate) fn launch_local<'a>(
    bundle: &Bundle,
    budget: VmBudget,
    run_dir: &Path,
    cancellation: &'a Cancellation,
    objects: Option<&File>,
    root: &File,
    start: LocalStart,
    run_id: &str,
    timeout: Duration,
    handshake: Duration,
) -> Result<LocalVm<'a>> {
    ensure!(vsock::valid_run_id(run_id), "invalid local KVM boot run ID");
    ensure!(
        budget.root_bytes == start.stamp.root_bytes,
        "local KVM root stamp does not match the assigned capacity"
    );
    validate_local_root(root, budget.root_bytes)?;
    let budget = budget.enforce(start.budget, false)?;
    if let Some(objects) = objects {
        validate_objects(objects)?;
    } else {
        ensure!(
            start.mode == LocalMode::Enter,
            "local KVM install/build requires an object disk"
        );
    }
    let vm = launch_vm(
        bundle,
        budget,
        cancellation,
        Launch {
            group: None,
            directory: RunDirectory::Caller(run_dir),
            objects,
            root,
            boot: Boot::Local {
                start,
                run_id,
                architecture: &bundle.profile().architecture,
            },
            deadlines: Deadlines::new(timeout, handshake)?,
        },
    )?;
    Ok(LocalVm {
        vm,
        completed: false,
    })
}

fn validate_objects(objects: &File) -> Result<()> {
    let metadata = objects.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() >= SECTOR && metadata.len().is_multiple_of(SECTOR),
        "KVM object disk must be a regular file padded to whole sectors"
    );
    Ok(())
}

fn validate_local_root(root: &File, bytes: u64) -> Result<()> {
    let metadata = root.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() == bytes
            && bytes.is_multiple_of(SECTOR)
            && fcntl_getfl(root)?.intersection(OFlags::ACCMODE) == OFlags::RDWR,
        "local KVM root disk must be a read-write regular file of the assigned sector-aligned capacity"
    );
    Ok(())
}

struct Deadlines {
    wall: Instant,
    boot: Instant,
}

impl Deadlines {
    fn new(timeout: Duration, handshake: Duration) -> Result<Self> {
        let start = Instant::now();
        Ok(Self {
            wall: start
                .checked_add(timeout)
                .context("invalid KVM wall deadline")?,
            boot: start
                .checked_add(handshake.min(timeout))
                .context("invalid KVM boot deadline")?,
        })
    }
}

enum RunDirectory<'a> {
    Scratch(TempDir),
    Caller(&'a Path),
}

impl RunDirectory<'_> {
    fn configure(self, command: &mut Command) -> Option<TempDir> {
        match self {
            Self::Scratch(directory) => {
                command.arg("-no-reboot");
                Some(directory)
            }
            Self::Caller(run_dir) => {
                // Do not translate a guest reboot into a successful exit.
                command.current_dir(run_dir);
                None
            }
        }
    }
}

struct Launch<'a> {
    group: Option<&'a Path>,
    directory: RunDirectory<'a>,
    objects: Option<&'a File>,
    root: &'a File,
    boot: Boot<'a>,
    deadlines: Deadlines,
}

fn launch_vm<'a>(
    bundle: &Bundle,
    budget: VmBudget,
    cancellation: &'a Cancellation,
    launch: Launch<'_>,
) -> Result<Vm<'a>> {
    let Launch {
        group,
        directory,
        objects,
        root,
        boot,
        deadlines,
    } = launch;
    let mut secret = Secret::new([0; SECRET_LEN]);
    vsock::random(secret.as_mut())?;
    let auth = credential_disk(&secret)?;
    let listener = Listeners::bind().context("listen on three private AF_VSOCK ports")?;
    let ports = listener.ports()?;
    let cid = guest_cid()?;
    let run_id = boot.run_id();
    let console = match bundle.profile().architecture.as_str() {
        "aarch64" => "ttyAMA0",
        _ => "ttyS0",
    };
    let mode = boot.mode();
    // Wait for the host to stop a panicking local guest instead of rebooting
    // into a signed init that would power off after its boot handshake fails.
    let panic = if mode.is_some() { 0 } else { 1 };
    let mut boot_args = format!(
        "rdinit=/init panic={panic} noresume quiet loglevel=3 console={console} obsr.run={run_id} obsr.vsock={},{},{}",
        ports[0], ports[1], ports[2]
    );
    if let Some(mode) = mode {
        boot_args.push_str(" obsr.local=");
        boot_args.push_str(mode.as_str());
    }
    ensure!(cancellation.reason().is_none(), "KVM boot canceled");
    let mut command = native_command(bundle, group, cid, budget.memory_bytes, budget.jobs);
    let directory = directory.configure(&mut command);
    command.args([
        "-append",
        &boot_args,
        "-chardev",
        "stdio,id=boot,signal=off",
        "-serial",
        "chardev:boot",
    ]);
    disk(&mut command, "obsr-root", root, false);
    if let Some(objects) = objects {
        disk(&mut command, "obsr-objects", objects, true);
    }
    disk(&mut command, "obsr-auth", &auth, true);
    let mut process = Process::spawn(&mut command, directory)?;
    let lanes = listener.authenticate(cid, boot, &secret, deadlines.boot, || {
        boot_alive(&mut process, cancellation, deadlines.boot)
    });
    match lanes {
        Ok(lanes) => Ok(Vm {
            lanes,
            process,
            cancellation,
            wall: deadlines.wall,
            cancel_forwarded: false,
        }),
        Err(boot_error) => {
            process.stop(Duration::ZERO).map_err(ReapError::new)?;
            Err(boot_error).context("authenticate native KVM guest")
        }
    }
}

fn boot_alive(process: &mut Process, cancellation: &Cancellation, deadline: Instant) -> Result<()> {
    if let Some(status) = process.status()? {
        let diagnostic = process.diagnostic();
        bail!("QEMU exited before authentication: {status}; {diagnostic}");
    }
    if Instant::now() >= deadline {
        cancellation.stop(StopReason::Timeout);
    }
    ensure!(cancellation.reason().is_none(), "KVM boot canceled");
    Ok(())
}

fn verify_cpu_quota(group: &Path, ceiling: u64) -> Result<()> {
    let limit = fs::read_to_string(group.join("cpu.max")).context("read the KVM CPU quota")?;
    let mut fields = limit.split_ascii_whitespace();
    let quota: u64 = fields.next().context("missing KVM CPU quota")?.parse()?;
    let period: u64 = fields.next().context("missing KVM CPU period")?.parse()?;
    ensure!(
        quota > 0
            && period > 0
            && fields.next().is_none()
            && u128::from(quota) * 1000 <= u128::from(ceiling) * u128::from(period),
        "KVM job cgroup does not enforce the validated CPU ceiling"
    );
    Ok(())
}

fn credential_disk(secret: &Secret) -> Result<File> {
    let mut file = File::from(memfd_create(
        "obsr-auth",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    file.set_len(SECTOR)?;
    file.write_all(secret.as_ref())?;
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    Ok(file)
}

fn guest_cid() -> Result<u32> {
    let mut random = [0; size_of::<u32>()];
    vsock::random(&mut random)?;
    // Exclude the reserved low CIDs and VMADDR_CID_ANY.
    Ok(3 + u32::from_ne_bytes(random) % (u32::MAX - 3))
}

fn fd_path(file: &File) -> PathBuf {
    // Reopen the exact verified inode by descriptor without an exec-time
    // inheritance window or a second lookup in the administrator's bundle.
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    ))
}

fn native_command(
    bundle: &Bundle,
    group: Option<&Path>,
    cid: u32,
    memory_bytes: u64,
    cpus: u32,
) -> Command {
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .env_clear()
        .args([
            "--pdeathsig",
            "KILL",
            "--no-new-privs",
            "--",
            "/bin/sh",
            "-c",
            ENTER,
            "obsr-qemu",
        ])
        .arg(std::process::id().to_string())
        .arg(group.unwrap_or_else(|| Path::new("")))
        .arg(bundle.machine.binary)
        .args([
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-machine",
            bundle.machine.model,
            "-accel",
            "kvm",
            "-cpu",
            CPU,
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        ])
        .args(["-m", &format!("{}M", memory_bytes / MIB)])
        .args(["-smp", &format!("cpus={cpus},maxcpus={cpus}")])
        .arg("-bios")
        .arg(fd_path(&bundle.firmware))
        .arg("-kernel")
        .arg(fd_path(&bundle.kernel))
        .arg("-initrd")
        .arg(fd_path(&bundle.initramfs))
        .args(["-device", &format!("{VSOCK_DEVICE},guest-cid={cid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn disk(command: &mut Command, name: &str, file: &File, read_only: bool) {
    // JSON block options prevent path text from being interpreted as QEMU
    // options. Explicit raw format never probes a guest-writable image.
    let block = json!({
        "driver": "raw", "read-only": read_only, "node-name": name,
        "file": { "driver": "file", "filename": fd_path(file), "read-only": read_only },
    });
    command.args(["-blockdev", &block.to_string()]);
    command.args([
        "-device",
        &format!("{BLOCK_DEVICE},drive={name},serial={name}"),
    ]);
}

pub(super) fn probe(bundle: &Bundle) -> Result<()> {
    for path in ["/dev/kvm", "/dev/vhost-vsock"] {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("open authorized KVM device {path}"))?;
        ensure!(
            device.metadata()?.file_type().is_char_device(),
            "{path} is not a character device"
        );
    }
    let listeners = Listeners::bind().context("probe AF_VSOCK host listeners")?;
    listeners.ports()?;
    let mut command = native_command(bundle, None, guest_cid()?, 256 * MIB, 1);
    command
        .args(["-no-reboot", "-S", "-qmp", "stdio"])
        .stdin(Stdio::piped());
    let mut process = Process::spawn(&mut command, None)?;
    let result = (|| {
        let mut control = process
            .child
            .as_mut()
            .and_then(|child| child.stdin.take())
            .context("missing native QEMU probe control pipe")?;
        control.write_all(b"{\"execute\":\"qmp_capabilities\"}\n{\"execute\":\"quit\"}\n")?;
        let status = process
            .until(Instant::now() + PROBE_TIMEOUT)?
            .context("native QEMU and firmware probe timed out")?;
        if !status.success() {
            let diagnostic = process.diagnostic();
            bail!("native QEMU, KVM or firmware probe failed: {status}; {diagnostic}");
        }
        Ok(())
    })();
    process.stop(Duration::ZERO).map_err(ReapError::new)?;
    result
}

struct Vm<'a> {
    lanes: Lanes,
    process: Process,
    cancellation: &'a Cancellation,
    wall: Instant,
    cancel_forwarded: bool,
}

impl Transport for Vm<'_> {
    fn control_prefix(&self) -> u64 {
        1
    }

    fn send(&mut self, envelope: Envelope, deadline: Instant) -> Result<()> {
        let cancel = matches!(envelope.body, Some(Body::Cancel(_)));
        let deadline = if cancel {
            deadline
        } else {
            deadline.min(self.wall)
        };
        let result = self.lanes.send(&envelope, deadline);
        self.check_wall();
        result.with_context(|| format!("send native KVM frame; {}", self.process.diagnostic()))?;
        self.cancel_forwarded |= cancel;
        Ok(())
    }

    fn receive(&mut self, deadline: Instant) -> Result<Option<Envelope>> {
        let result = self.lanes.receive(deadline.min(self.wall));
        self.check_wall();
        result.with_context(|| format!("receive native KVM frame; {}", self.process.diagnostic()))
    }

    fn reap(self) -> Result<()> {
        let Self {
            lanes,
            mut process,
            cancel_forwarded,
            ..
        } = self;
        let grace = if cancel_forwarded {
            CANCEL_GRACE
        } else {
            Duration::ZERO
        };
        let result = process.stop(grace);
        drop(lanes);
        result
    }
}

impl Vm<'_> {
    fn check_wall(&self) {
        if Instant::now() >= self.wall {
            self.cancellation.stop(StopReason::Timeout);
        }
    }
}

/// Authenticated local VM with caller-owned storage and an explicit poweroff result.
pub(crate) struct LocalVm<'a> {
    vm: Vm<'a>,
    completed: bool,
}

impl LocalVm<'_> {
    /// Borrow the nonblocking bidirectional control lane for the local shell.
    pub(crate) fn pty(&mut self) -> &mut File {
        self.vm.lanes.control()
    }

    /// Require a successful guest poweroff after completion, otherwise force shutdown.
    pub(crate) fn finish(self, completed: bool) -> Result<()> {
        let Vm {
            lanes, mut process, ..
        } = self.vm;
        if completed {
            let result = process.poweroff(REAP_TIMEOUT);
            drop(lanes);
            result
        } else {
            // EOF lets the guest close the session and reap jobs before forced stop.
            drop(lanes);
            process.stop(CANCEL_GRACE)
        }
    }
}

impl Transport for LocalVm<'_> {
    fn control_prefix(&self) -> u64 {
        self.vm.control_prefix()
    }

    fn send(&mut self, envelope: Envelope, deadline: Instant) -> Result<()> {
        self.vm.send(envelope, deadline)
    }

    fn receive(&mut self, deadline: Instant) -> Result<Option<Envelope>> {
        let message = self.vm.receive(deadline)?;
        if let Some(Body::Finished(finished)) = message.as_ref().and_then(|e| e.body.as_ref()) {
            self.completed = finished
                .report
                .as_ref()
                .is_some_and(|report| report.outcome == Outcome::Success as i32);
        }
        Ok(message)
    }

    fn reap(self) -> Result<()> {
        let completed =
            self.completed && !self.vm.cancel_forwarded && self.vm.cancellation.reason().is_none();
        self.finish(completed)
    }
}

struct Process {
    child: Option<Child>,
    directory: Option<TempDir>,
    stderr: UnixStream,
}

impl Process {
    fn spawn(command: &mut Command, directory: Option<TempDir>) -> Result<Self> {
        // Bounded kernel buffering: QEMU cannot block on or fill a host log.
        let (stderr, writer) = UnixStream::pair()?;
        stderr.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        command.stdout(Stdio::from(OwnedFd::from(writer.try_clone()?)));
        command.stderr(Stdio::from(OwnedFd::from(writer)));
        let child = command.spawn().context("spawn supervised native QEMU")?;
        Ok(Self {
            child: Some(child),
            directory,
            stderr,
        })
    }

    fn diagnostic(&self) -> String {
        let mut bytes = Vec::new();
        let _ = (&self.stderr)
            .take(MAX_DIAGNOSTIC_BYTES)
            .read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes)
            .trim()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    }

    fn status(&mut self) -> Result<Option<ExitStatus>> {
        self.child
            .as_mut()
            .context("missing QEMU child")?
            .try_wait()
            .context("wait for QEMU")
    }

    fn until(&mut self, deadline: Instant) -> Result<Option<ExitStatus>> {
        loop {
            if let Some(status) = self.status()? {
                return Ok(Some(status));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            thread::sleep(PROCESS_POLL.min(remaining));
        }
    }

    fn stop(&mut self, grace: Duration) -> Result<()> {
        let result = self.stop_child(grace);
        self.child = None;
        if let Some(directory) = self.directory.take() {
            if result.is_err() {
                let _ = directory.keep();
            } else {
                directory
                    .close()
                    .context("remove reaped KVM scratch disk")?;
            }
        }
        result
    }

    fn stop_child(&mut self, grace: Duration) -> Result<()> {
        if self.until(Instant::now() + grace)?.is_none() {
            if let Err(error) = self.child.as_mut().context("missing QEMU child")?.kill()
                && self.status()?.is_none()
            {
                return Err(error).context("kill QEMU isolation boundary");
            }
            ensure!(
                self.until(Instant::now() + REAP_TIMEOUT)?.is_some(),
                "could not confirm QEMU process exit"
            );
        }
        Ok(())
    }

    fn poweroff(&mut self, grace: Duration) -> Result<()> {
        let exited = self.until(Instant::now() + grace);
        // Run the same cleanup on failure, but forced termination is never
        // accepted as proof of poweroff.
        self.stop(Duration::ZERO)?;
        let status = exited?.context("guest did not power off after successful completion")?;
        ensure!(
            status.success(),
            "QEMU failed after successful guest completion: {status}; {}",
            self.diagnostic()
        );
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.stop(Duration::ZERO);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use super::*;

    #[test]
    fn physical_allocation_covers_overhead_and_respects_project_cpu_cap() -> Result<()> {
        let limit = Budget {
            cpu_limit_millis: 1500,
            memory_bytes: 128 * MIB + 1,
            disk_bytes: 9 * MIB + 33,
            jobs: 2,
        };
        let vm = VmBudget {
            memory_bytes: limit.memory_bytes + 8 * MIB,
            root_bytes: limit.disk_bytes + MIB,
            jobs: limit.jobs + 1,
        };
        assert!(vm.enforce(limit, false).is_err());
        let delegated = vm.enforce(limit, true)?;
        assert_eq!(delegated.memory_bytes, 136 * MIB);
        assert_eq!(delegated.root_bytes, 10 * MIB);
        assert_eq!(delegated.jobs, limit.jobs);
        assert!(
            VmBudget {
                root_bytes: 8 * MIB,
                ..vm
            }
            .enforce(limit, true)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn cgroup_quota_must_enforce_the_grant() -> Result<()> {
        let group = tempfile::tempdir()?;
        let control = group.path().join("cpu.max");
        fs::write(&control, "150000 100000\n")?;
        verify_cpu_quota(group.path(), 1500)?;
        assert!(verify_cpu_quota(group.path(), 1499).is_err());
        fs::write(control, "max 100000\n")?;
        assert!(verify_cpu_quota(group.path(), 1500).is_err());
        Ok(())
    }

    #[test]
    fn local_root_requires_an_exact_read_write_regular_inode() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("root.raw");
        let root = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        root.set_len(2 * SECTOR)?;
        root.write_all_at(b"saved", 0)?;

        validate_local_root(&root, 2 * SECTOR)?;
        assert!(validate_local_root(&root, SECTOR).is_err());
        assert!(validate_local_root(&File::open(&path)?, 2 * SECTOR).is_err());
        let write_only = OpenOptions::new().write(true).open(&path)?;
        assert!(validate_local_root(&write_only, 2 * SECTOR).is_err());
        let dir = File::open(directory.path())?;
        assert!(validate_local_root(&dir, dir.metadata()?.len()).is_err());
        let mut saved = [0; 5];
        root.read_exact_at(&mut saved, 0)?;
        assert_eq!(&saved, b"saved");
        Ok(())
    }

    #[test]
    fn process_cleanup_preserves_caller_disk_but_removes_service_scratch() -> Result<()> {
        let caller = tempfile::tempdir()?;
        let caller_root = caller.path().join("root.raw");
        fs::write(&caller_root, b"saved local root")?;
        let mut command = Command::new("/bin/cat");
        command.stdin(Stdio::piped());
        let directory = RunDirectory::Caller(caller.path()).configure(&mut command);
        let mut process = Process::spawn(&mut command, directory)?;
        assert!(process.poweroff(Duration::ZERO).is_err());
        assert_eq!(fs::read(caller_root)?, b"saved local root");

        let scratch = tempfile::tempdir()?;
        let scratch_root = scratch.path().join("scratch.raw");
        fs::write(&scratch_root, b"disposable service root")?;
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec /bin/cat"]).stdin(Stdio::piped());
        let directory = RunDirectory::Scratch(scratch).configure(&mut command);
        let mut process = Process::spawn(&mut command, directory)?;
        process.stop(Duration::ZERO)?;
        assert!(!scratch_root.exists());
        Ok(())
    }

    #[test]
    fn local_poweroff_requires_a_successful_process_exit() -> Result<()> {
        let mut process = Process::spawn(&mut Command::new("/bin/true"), None)?;
        process.poweroff(REAP_TIMEOUT)?;
        let mut process = Process::spawn(&mut Command::new("/bin/false"), None)?;
        assert!(process.poweroff(REAP_TIMEOUT).is_err());
        Ok(())
    }
}
