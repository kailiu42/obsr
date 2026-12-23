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
use obsr_proto::builder::v1::{Envelope, StopReason, envelope::Body};
use rustix::fs::{FallocateFlags, MemfdFlags, SealFlags, fallocate, fcntl_add_seals, memfd_create};
use serde_json::json;
use tempfile::TempDir;

use super::{
    Bundle,
    bundle::{BLOCK_DEVICE, CPU, VSOCK_DEVICE},
    vsock::{self, Lanes, Listeners, SECRET_LEN, Secret},
};
use crate::{
    core::{Budget, ValidatedSpec},
    driver::{self, Cancellation, ReapError, RunRequest, RunResult, Transport},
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
    let object_bytes = objects.metadata()?.len();
    ensure!(
        object_bytes >= SECTOR && object_bytes.is_multiple_of(SECTOR),
        "KVM object disk must be padded to whole sectors"
    );
    let limits = spec
        .spec()
        .limits
        .as_ref()
        .context("missing KVM build limits")?;
    let start = Instant::now();
    let wall = start
        .checked_add(Duration::from_millis(limits.wall_timeout_ms))
        .context("invalid KVM wall deadline")?;
    let deadline = start
        .checked_add(Duration::from_millis(
            limits.handshake_timeout_ms.min(limits.wall_timeout_ms),
        ))
        .context("invalid KVM boot deadline")?;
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

    let mut secret = Secret::new([0; SECRET_LEN]);
    vsock::random(secret.as_mut())?;
    let auth = credential_disk(&secret)?;
    let listener = Listeners::bind().context("listen on three private AF_VSOCK ports")?;
    let ports = listener.ports()?;
    let cid = guest_cid()?;
    let run_id = &spec.spec().run_id;
    let console = match bundle.profile().architecture.as_str() {
        "aarch64" => "ttyAMA0",
        _ => "ttyS0",
    };
    let boot_args = format!(
        "rdinit=/init panic=1 noresume quiet loglevel=3 console={console} obsr.run={run_id} obsr.vsock={},{},{}",
        ports[0], ports[1], ports[2]
    );
    ensure!(cancellation.reason().is_none(), "KVM boot canceled");
    let mut command = native_command(bundle, group, cid, budget.memory_bytes, budget.jobs);
    command.args([
        "-append",
        &boot_args,
        "-chardev",
        "stdio,id=boot,signal=off",
        "-serial",
        "chardev:boot",
    ]);
    disk(&mut command, "obsr-root", &scratch, false);
    disk(&mut command, "obsr-objects", objects, true);
    disk(&mut command, "obsr-auth", &auth, true);
    let mut process = Process::spawn(&mut command, Some(directory))?;
    let lanes = listener.authenticate(cid, spec, &secret, deadline, || {
        boot_alive(&mut process, cancellation, deadline)
    });
    match lanes {
        Ok(lanes) => Ok(Vm {
            lanes,
            process,
            cancellation,
            wall,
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
            "-no-reboot",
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
    command.args(["-S", "-qmp", "stdio"]).stdin(Stdio::piped());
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
}
