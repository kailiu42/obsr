// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    borrow::Borrow,
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::{
            fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
            net::UnixStream,
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use obsr_proto::builder::v1::{Envelope, Outcome, StopReason, envelope::Body};
use rustix::fs::{
    Access, MemfdFlags, Mode, OFlags, SealFlags, access, fchmod, fcntl_add_seals, fcntl_getfl,
    memfd_create,
};
use rustix::process::{geteuid, getuid};
use serde_json::json;
use tempfile::TempDir;

use super::{
    BootPlan, BootSource,
    bundle::{BLOCK_DEVICE, CPU, Machine, VSOCK_DEVICE},
    extract::{SelectionError, matches_project_object},
    vsock::{self, Boot, Lanes, Listeners, SECRET_LEN, Secret},
};
use crate::{
    core::{Budget, TrustedProfile, ValidatedSpec},
    driver::{self, Cancellation, ReapError, RunRequest, RunResult, Transport},
    local::{LocalMode, LocalStart},
};

const MIB: u64 = 1024 * 1024;
const SECTOR: u64 = 512;
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const CANCEL_GRACE: Duration = Duration::from_millis(250);
const PROCESS_POLL: Duration = Duration::from_millis(10);
const MAX_DIAGNOSTIC_BYTES: u64 = 8192;
const KVM_DEVICES: [&str; 2] = ["/dev/kvm", "/dev/vhost-vsock"];
const SETPRIV: &str = "/usr/bin/setpriv";

// setpriv binds process lifetime to the spawning worker thread. The PPID
// check closes the window where the worker died before setpriv could arm it.
// Move the current process before QEMU creates threads. Record the attempted
// exec and any failure on a separate host-only descriptor, never in guest logs.
// The launcher reopens only pinned worker descriptors, then forwards them over
// exec using fixed descriptors before any change of UID.
const ENTER: &str = r#"
shopt -s execfail
[ "$PPID" = "$1" ] || exit 125
exec 9<> "$3" || exit 125
if [ -n "$2" ]; then
    if ! printf '%s\n' "$$" > "$2/cgroup.procs"; then
        printf C >&9
        exit 125
    fi
fi
if ! {
    { [ -z "$4" ] || exec 4< "$4"; } &&
    { [ -z "$5" ] || exec 5< "$5"; } &&
    { [ -z "$6" ] || exec 6<> "$6"; } &&
    { [ -z "$7" ] || exec 7< "$7"; } &&
    { [ -z "$8" ] || exec 8< "$8"; }
}; then
    printf F >&9
    exit 125
fi
shift 8
exec "$@"
printf I >&9
exit 125
"#;

const EXEC_QEMU: &str = r#"
shopt -s execfail
[ "$PPID" = "$1" ] || exit 125
shift
if (( EUID == 0 )); then
    printf I >&9
    exit 125
fi
printf R >&9 || exit 125
# A group redirection restores the status descriptor if exec fails, but
# the descriptor and Bash's saved copy are closed in the new executable.
{ exec "$@"; } 9>&-
printf E >&9
exit 125
"#;

const CHECK_DEVICE_ACCESS: &str = r#"
if ! [[ -f "$1" && -x "$1" ]]; then
    printf 'cannot execute native QEMU at %s\n' "$1" >&2
    exit 125
fi
shift
for path; do
    if ! [[ -c "$path" ]] || ! ( : <> "$path" ); then
        printf 'cannot open authorized KVM device %s\n' "$path" >&2
        exit 125
    fi
done
"#;

/// The host-observed stage of a native KVM attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStage {
    /// Validate the run and its boot inputs.
    Select,
    /// Prepare host resources and spawn supervised QEMU.
    Launch,
    /// Establish the three independently authenticated lanes.
    Authenticate,
    /// Verify the runner's protocol capabilities before sending Start.
    Ready,
    /// Send Start and wait for verified acceptance.
    Start,
    /// Process the accepted session and verify its report.
    Report,
}

/// Stage context for a native KVM failure; it does not by itself assign host blame.
#[derive(Debug, thiserror::Error)]
#[error("native KVM {stage:?}")]
pub struct BootError {
    /// The stage at which the failure was detected.
    pub stage: BootStage,
}

impl BootError {
    pub(super) fn at<T>(result: Result<T>, stage: BootStage) -> Result<T> {
        result.map_err(|error| {
            if error.is::<Self>() {
                error
            } else {
                error.context(Self { stage })
            }
        })
    }
}

/// Evidence that native KVM failed for a host-only reason, independent of guest behavior.
#[derive(Debug, thiserror::Error)]
#[error("native KVM host failure")]
pub struct HostBootError;

/// Physical virtual machine allocation backed by the host's admitted resource budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    /// Guest RAM including the signed boot environment, rounded down to whole MiB.
    pub memory_bytes: u64,
    /// Logical root disk size, including any charged filesystem overhead.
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
    plan: &BootPlan,
    budget: VmBudget,
    run_dir: &Path,
    request: RunRequest<'_>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    execute_in_cgroup(plan, budget, run_dir, None, request, events)
}

/// Execute one authenticated native KVM build inside an optional job cgroup.
///
/// `group`, when supplied, is a trusted cgroup v2 directory. Its CPU quota must
/// be configured before calling this function and must not be widened during the run.
/// `run_dir` is a trusted slot directory inaccessible to recipes.
///
/// # Errors
/// Rejects mismatched profile identities, invalid resources or input, failed
/// authentication, unverified protocol results, and failed cleanup.
pub fn execute_in_cgroup(
    plan: &BootPlan,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    request: RunRequest<'_>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    execute_with_plan(
        plan.profile(),
        budget,
        run_dir,
        group,
        request,
        |_, _| Ok(plan),
        events,
    )
}

/// Select a boot plan from the validated inputs, then execute one native KVM build.
///
/// `select` runs once after validation and before launch. The selected plan
/// must match `profile` and the validated VMinstall object.
/// As in [`execute_in_cgroup`], the cgroup and run directory must be trusted.
///
/// # Errors
/// Reports callback failures at [`BootStage::Select`]; selection and launch errors
/// retain the evidence needed to distinguish host failure from ambiguous guest failure.
pub fn execute_selected_in_cgroup(
    profile: &TrustedProfile,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    request: RunRequest<'_>,
    select: impl FnOnce(&File, &ValidatedSpec) -> Result<BootPlan>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    execute_with_plan(profile, budget, run_dir, group, request, select, events)
}

fn execute_with_plan<P: Borrow<BootPlan>>(
    profile: &TrustedProfile,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    request: RunRequest<'_>,
    select: impl FnOnce(&File, &ValidatedSpec) -> Result<P>,
    events: impl FnMut(&Body),
) -> Result<RunResult> {
    let cancellation = request.cancellation;
    let stage = Cell::new(BootStage::Select);
    let result = (|| {
        if let Some(reason) = cancellation.reason() {
            return Ok(driver::stopped(reason));
        }
        ensure!(
            request.profile == profile,
            "run profile does not match its signed runner"
        );
        ensure!(
            vsock::valid_run_id(request.run_id),
            "invalid KVM boot run ID"
        );
        if group.is_some_and(|group| !group.is_absolute()) {
            return Err(anyhow!("job cgroup path must be absolute").context(HostBootError));
        }
        driver::execute(
            request,
            |objects, spec| {
                let selected = select(objects, spec).map_err(selection_failure)?;
                let plan = selected.borrow();
                ensure!(
                    plan.profile() == profile,
                    "selected kernel does not match the signed runner profile"
                );
                let BootSource::Project { rpm_sha256, .. } = plan.source();
                ensure!(
                    matches_project_object(spec, rpm_sha256),
                    "selected kernel does not match the validated VMinstall object"
                );
                stage.set(BootStage::Launch);
                let mut vm = launch(plan, budget, run_dir, group, cancellation, objects, spec)?;
                stage.set(BootStage::Start);
                vm.stage = Some(&stage);
                Ok(vm)
            },
            events,
        )
    })();
    if let Some(reason) = cancellation.reason()
        && result.as_ref().is_err_and(|error| !error.is::<ReapError>())
    {
        return Ok(driver::stopped(reason));
    }
    BootError::at(result, stage.get())
}

fn selection_failure(error: anyhow::Error) -> anyhow::Error {
    let error = if matches!(
        error.downcast_ref::<SelectionError>(),
        Some(SelectionError::ExitUnconfirmed { .. })
    ) {
        // The driver must not turn an unconfirmed extractor exit into a stop.
        ReapError::new(error).into()
    } else {
        error
    };
    error.context(BootError {
        stage: BootStage::Select,
    })
}

fn launch<'a>(
    plan: &BootPlan,
    budget: VmBudget,
    run_dir: &Path,
    group: Option<&Path>,
    cancellation: &'a Cancellation,
    objects: &File,
    spec: &ValidatedSpec,
) -> Result<Vm<'a>> {
    if let Some(group) = group {
        verify_cpu_quota(group, spec.budget().cpu_limit_millis).context(HostBootError)?;
    }
    let budget = budget
        .enforce(spec.budget(), group.is_some())
        .context(HostBootError)?;
    BootError::at(validate_objects(objects), BootStage::Select)?;
    let limits = spec
        .spec()
        .limits
        .as_ref()
        .context("missing KVM build limits")?;
    let deadlines = Deadlines::new(
        Duration::from_millis(limits.wall_timeout_ms),
        Duration::from_millis(limits.handshake_timeout_ms),
    )?;
    let (directory, scratch) = scratch_disk(run_dir, budget.root_bytes).context(HostBootError)?;
    launch_vm(
        plan,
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
/// The caller locks the root and supplies an inode of the exact disk capacity.
/// For Install, the inode must be new and read as zeroes; other modes preserve
/// its contents.
/// The launcher never assumes ownership of the root path.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit local boot inputs and deadlines"
)]
pub(crate) fn launch_local<'a>(
    plan: &BootPlan,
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
    let validated = (|| {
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
        Ok((budget, Deadlines::new(timeout, handshake)?))
    })();
    let (budget, deadlines) = BootError::at(validated, BootStage::Select)?;
    let vm = launch_vm(
        plan,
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
                architecture: &plan.profile().architecture,
            },
            deadlines,
        },
    )?;
    Ok(LocalVm {
        vm,
        completed: false,
    })
}

fn scratch_disk(parent: &Path, root_bytes: u64) -> Result<(TempDir, File)> {
    let directory = tempfile::Builder::new()
        .prefix("native-kvm-")
        .tempdir_in(parent)?;
    let scratch = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.path().join("scratch.raw"))?;
    scratch
        .set_len(root_bytes)
        .context("size the sparse writable KVM disk")?;
    Ok((directory, scratch))
}

fn validate_objects(objects: &File) -> Result<()> {
    let metadata = objects
        .metadata()
        .context("stat the KVM object disk")
        .context(HostBootError)?;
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
            Self::Scratch(directory) => Some(directory),
            Self::Caller(run_dir) => {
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
    plan: &BootPlan,
    budget: VmBudget,
    cancellation: &'a Cancellation,
    launch: Launch<'_>,
) -> Result<Vm<'a>> {
    let stage = Cell::new(BootStage::Launch);
    let result = (|| {
        let Launch {
            group,
            directory,
            objects,
            root,
            boot,
            deadlines,
        } = launch;
        check_boot_stop(cancellation)?;
        let machine = plan.machine();
        let identity = RuntimeIdentity::for_devices().context(HostBootError)?;
        identity.check_devices(machine).context(HostBootError)?;
        let mut secret = Secret::new([0; SECRET_LEN]);
        vsock::random(secret.as_mut()).context(HostBootError)?;
        let auth = credential_disk(&secret).context(HostBootError)?;
        let (kernel, initrd) = (plan.kernel(), plan.initrd());
        if matches!(identity, RuntimeIdentity::Nobody { .. }) {
            // QEMU's kernel and initrd loaders also use plain fopen/open.
            // Permit read-only reopening of these sealed, anonymous memfds
            // by the unprivileged process through its own inherited FDs.
            for file in [kernel, initrd] {
                fchmod(file, Mode::RUSR | Mode::RGRP | Mode::ROTH)
                    .context("make sealed boot memfd readable after privilege drop")
                    .context(HostBootError)?;
            }
        }
        let listener = Listeners::bind().context(HostBootError)?;
        let ports = listener.ports().context(HostBootError)?;
        let cid = guest_cid().context(HostBootError)?;
        let launcher = LaunchStatus::new().context(HostBootError)?;
        let mut command = native_command(
            machine,
            [Some(kernel), Some(initrd), Some(root), objects, Some(&auth)],
            group,
            &launcher,
            &identity,
            cid,
            budget,
        );
        let directory = directory.configure(&mut command);
        command.args([
            "-append",
            &boot_arguments(machine, &boot, ports),
            "-chardev",
            "stdio,id=boot,signal=off",
            "-serial",
            "chardev:boot",
        ]);
        disk(&mut command, "obsr-root", 6, 1, false);
        if objects.is_some() {
            disk(&mut command, "obsr-objects", 7, 2, true);
        }
        disk(&mut command, "obsr-auth", 8, 3, true);
        check_boot_stop(cancellation)?;
        if Instant::now() >= deadlines.boot {
            return Err(
                anyhow!("KVM launcher deadline expired before spawn").context(HostBootError)
            );
        }
        let mut process = Process::spawn(&mut command, directory).context(HostBootError)?;
        if let Err(error) = launcher.wait_ready(&mut process, cancellation, deadlines.boot) {
            let cleanup = process.stop(Duration::ZERO);
            return ReapError::after(Err(error), cleanup);
        }
        authenticate_process(
            process,
            cancellation,
            &deadlines,
            &stage,
            &launcher,
            |heartbeat| {
                listener.authenticate(cid, boot, &secret, deadlines.boot, &stage, heartbeat)
            },
        )
    })();
    BootError::at(result, stage.get())
}

fn authenticate_process<'a>(
    mut process: Process,
    cancellation: &'a Cancellation,
    deadlines: &Deadlines,
    stage: &Cell<BootStage>,
    launcher: &LaunchStatus,
    authenticate: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<Lanes>,
) -> Result<Vm<'a>> {
    stage.set(BootStage::Authenticate);
    let lanes =
        authenticate(&mut || boot_alive(&mut process, cancellation, launcher)).and_then(|lanes| {
            check_boot_stop(cancellation)?;
            ensure!(
                Instant::now() < deadlines.boot,
                "KVM boot authentication timed out"
            );
            Ok(lanes)
        });
    match lanes {
        Ok(lanes) => Ok(Vm {
            lanes,
            process,
            cancellation,
            wall: deadlines.wall,
            cancel_forwarded: false,
            stage: None,
        }),
        Err(error) => {
            // A launcher error can arrive after the parent observed the exec
            // attempt, even if the socket deadline fired first.
            let cleanup = process.stop(Duration::ZERO);
            let error = check_boot_stop(cancellation)
                .err()
                .or_else(|| launcher.check_failure().err())
                .unwrap_or(error);
            let diagnostic = process.diagnostic();
            let error = if diagnostic.is_empty() {
                error
            } else {
                error.context(format!("QEMU diagnostic: {diagnostic}"))
            };
            ReapError::after(BootError::at(Err(error), stage.get()), cleanup)
        }
    }
}

fn check_boot_stop(cancellation: &Cancellation) -> Result<()> {
    ensure!(cancellation.reason().is_none(), "KVM boot canceled");
    Ok(())
}

fn boot_alive(
    process: &mut Process,
    cancellation: &Cancellation,
    launcher: &LaunchStatus,
) -> Result<()> {
    check_boot_stop(cancellation)?;
    if let Some(status) = BootError::at(process.status().context(HostBootError), BootStage::Launch)?
    {
        launcher.check_failure()?;
        bail!("QEMU exited before the boot handshake completed: {status}");
    }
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

fn worker_fd_path(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

struct LaunchStatus(File);

impl LaunchStatus {
    fn new() -> Result<Self> {
        Ok(Self(File::from(memfd_create(
            "obsr-kvm-launch",
            MemfdFlags::CLOEXEC,
        )?)))
    }

    fn check_failure(&self) -> Result<bool> {
        let result = (|| {
            let mut record = [0; 2];
            let size = self.0.read_at(&mut record, 0)?;
            match &record[..size] {
                b"" => Ok(false),
                b"R" => Ok(true),
                b"C" => bail!("KVM launcher could not enter the delegated cgroup"),
                b"F" => bail!("KVM launcher could not open the pinned VM descriptors"),
                b"I" => bail!("KVM launcher could not assume the unprivileged QEMU identity"),
                b"RE" => bail!("KVM launcher could not execute QEMU"),
                _ => bail!("invalid KVM launcher status"),
            }
        })();
        BootError::at(result.context(HostBootError), BootStage::Launch)
    }

    fn wait_ready(
        &self,
        process: &mut Process,
        cancellation: &Cancellation,
        deadline: Instant,
    ) -> Result<()> {
        loop {
            check_boot_stop(cancellation)?;
            if let Some(status) = process.status().context(HostBootError)? {
                if self.check_failure()? {
                    return Ok(());
                }
                return Err(
                    anyhow!("KVM launcher exited before attempting QEMU exec: {status}")
                        .context(HostBootError),
                );
            }
            if self.check_failure()? {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "KVM launcher timed out before QEMU exec"
            );
            thread::sleep(PROCESS_POLL.min(remaining));
        }
    }
}

#[derive(Debug)]
enum RuntimeIdentity {
    Current,
    Nobody { groups: Option<String> },
}

impl RuntimeIdentity {
    fn for_devices() -> Result<Self> {
        if !getuid().is_root() && !geteuid().is_root() {
            return Ok(Self::Current);
        }
        let mut groups = Vec::new();
        for path in KVM_DEVICES {
            let device = fs::metadata(path).with_context(|| format!("stat KVM device {path}"))?;
            ensure!(
                device.file_type().is_char_device(),
                "{path} is not a character device"
            );
            let gid = device.gid();
            let mode = device.mode();
            // Keep only device groups that actually provide group read/write
            // access; neither the root group nor the worker's groups carry over.
            if gid != 0
                && gid != 65_534
                && mode & 0o060 == 0o060
                && mode & 0o006 != 0o006
                && !groups.contains(&gid)
            {
                groups.push(gid);
            }
        }
        let groups = (!groups.is_empty()).then(|| {
            groups
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        });
        Ok(Self::Nobody { groups })
    }

    fn append_drop(&self, command: &mut Command) {
        if let Self::Nobody { groups } = self {
            // setuid/setgid clear PR_SET_PDEATHSIG; have setpriv restore it.
            command.args([
                "--pdeathsig",
                "keep",
                "--reuid",
                "65534",
                "--regid",
                "65534",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--bounding-set=-all",
            ]);
            if let Some(groups) = groups {
                command.arg("--groups").arg(groups);
            } else {
                command.arg("--clear-groups");
            }
        }
    }

    fn check_devices(&self, machine: &Machine) -> Result<()> {
        if matches!(self, Self::Current) {
            return check_devices();
        }
        let mut command = Command::new(SETPRIV);
        command.env_clear().arg("--no-new-privs");
        self.append_drop(&mut command);
        let output = command
            .args([
                "--",
                "/bin/bash",
                "-c",
                CHECK_DEVICE_ACCESS,
                "obsr-kvm-host",
            ])
            .arg(machine.binary)
            .args(KVM_DEVICES)
            .output()
            .context("start the unprivileged KVM host access check")?;
        ensure!(
            output.status.success(),
            "unprivileged KVM host access check failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }
}

fn launcher_command(
    group: Option<&Path>,
    status: &LaunchStatus,
    identity: &RuntimeIdentity,
    files: [Option<&File>; 5],
) -> Command {
    let mut command = Command::new(SETPRIV);
    let parent = std::process::id().to_string();
    command
        .env_clear()
        .args([
            "--pdeathsig",
            "KILL",
            "--no-new-privs",
            "--",
            "/bin/bash",
            "-c",
            ENTER,
            "obsr-qemu",
        ])
        .arg(&parent)
        .arg(group.unwrap_or_else(|| Path::new("")))
        .arg(worker_fd_path(&status.0))
        .args(files.map(|file| file.map(worker_fd_path).unwrap_or_default()));
    if matches!(identity, RuntimeIdentity::Nobody { .. }) {
        command.arg(SETPRIV);
        identity.append_drop(&mut command);
        command.arg("--");
    }
    command
        .args(["/bin/bash", "-c", EXEC_QEMU, "obsr-qemu"])
        .arg(&parent);
    command
}

fn native_command(
    machine: &Machine,
    files: [Option<&File>; 5],
    group: Option<&Path>,
    status: &LaunchStatus,
    identity: &RuntimeIdentity,
    cid: u32,
    budget: VmBudget,
) -> Command {
    let cpus = budget.jobs;
    let mut command = launcher_command(group, status, identity, files);
    command
        .arg(machine.binary)
        .args([
            "-no-user-config",
            "-nodefaults",
            "-no-reboot",
            "-nographic",
            "-vga",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-machine",
            machine.model,
            "-accel",
            "kvm",
            "-cpu",
            CPU,
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        ])
        .args(["-m", &format!("{}M", budget.memory_bytes / MIB)])
        .args(["-smp", &format!("cpus={cpus},maxcpus={cpus}")])
        .arg("-kernel")
        .arg("/proc/self/fd/4")
        .arg("-initrd")
        .arg("/proc/self/fd/5")
        .args(["-device", &format!("{VSOCK_DEVICE},guest-cid={cid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn boot_arguments(machine: &Machine, boot: &Boot<'_>, ports: [u32; 3]) -> String {
    let mode = boot.mode();
    // Keep a local panic from masquerading as a successful guest poweroff.
    let panic = if mode.is_some() { 0 } else { 1 };
    let mut arguments = format!(
        "rdinit=/obsr/runner panic={panic} noresume quiet loglevel=3 console={} obsr.run={} obsr.vsock={},{},{}",
        machine.console,
        boot.run_id(),
        ports[0],
        ports[1],
        ports[2]
    );
    if let Some(mode) = mode {
        arguments.push_str(" obsr.local=");
        arguments.push_str(mode.as_str());
    }
    arguments
}

fn disk(command: &mut Command, name: &str, fd: u8, set: u8, read_only: bool) {
    // JSON block options prevent path text from being interpreted as QEMU
    // options. Explicit raw format never probes a guest-writable image.
    let block = json!({
        "driver": "raw", "read-only": read_only, "node-name": name,
        "file": { "driver": "file", "filename": format!("/dev/fdset/{set}"), "read-only": read_only },
    });
    command.args(["-add-fd", &format!("fd={fd},set={set}")]);
    command.args(["-blockdev", &block.to_string()]);
    command.args([
        "-device",
        &format!("{BLOCK_DEVICE},drive={name},serial={name}"),
    ]);
}

/// Check native QEMU and KVM prerequisites without starting QEMU.
///
/// # Errors
/// Rejects unsupported host architectures and unavailable QEMU, KVM,
/// vhost-vsock or AF_VSOCK resources. Root callers check access as the
/// unprivileged runtime identity.
pub fn check_host() -> Result<()> {
    let arch = std::env::consts::ARCH;
    let machine = Machine::for_architecture(arch)
        .with_context(|| format!("unsupported native KVM architecture {arch}"))?;
    let path = Path::new(machine.binary);
    ensure!(
        fs::metadata(path)
            .with_context(|| format!("stat native QEMU executable {}", path.display()))?
            .is_file(),
        "{} is not a regular file",
        path.display()
    );
    access(path, Access::EXEC_OK)
        .with_context(|| format!("access native QEMU executable {}", path.display()))?;
    RuntimeIdentity::for_devices()?.check_devices(&machine)?;
    Listeners::bind()?.ports()?;
    Ok(())
}

fn check_devices() -> Result<()> {
    for path in KVM_DEVICES {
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
    Ok(())
}

struct Vm<'a> {
    lanes: Lanes,
    process: Process,
    cancellation: &'a Cancellation,
    wall: Instant,
    cancel_forwarded: bool,
    stage: Option<&'a Cell<BootStage>>,
}

impl Transport for Vm<'_> {
    fn start_timeout_is_error(&self) -> bool {
        true
    }

    fn control_prefix(&self) -> u64 {
        1
    }

    fn accepted(&mut self) {
        if let Some(stage) = self.stage {
            stage.set(BootStage::Report);
        }
    }

    fn send(&mut self, envelope: Envelope, deadline: Instant) -> Result<()> {
        let cancel = matches!(envelope.body, Some(Body::Cancel(_)));
        let deadline = if cancel {
            deadline
        } else {
            deadline.min(self.wall)
        };
        let cancellation = self.cancellation;
        let result = self.lanes.send(&envelope, deadline, || {
            cancel || cancellation.reason().is_none()
        });
        if !cancel {
            self.check_wall();
        }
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
        if self
            .stage
            .is_none_or(|stage| stage.get() == BootStage::Report)
            && Instant::now() >= self.wall
        {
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
        let exited = self
            .until(Instant::now() + grace)
            .and_then(|status| {
                status.context("guest did not power off after successful completion")
            })
            .and_then(|status| {
                ensure!(
                    status.success(),
                    "QEMU failed after successful guest completion: {status}; {}",
                    self.diagnostic()
                );
                Ok(())
            });
        // Run the same cleanup on failure, but forced termination is never
        // accepted as proof of poweroff.
        ReapError::after(exited, self.stop(Duration::ZERO))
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
    use socket2::{SockAddr, Socket, Type};

    use super::*;
    use crate::local::RootStamp;

    const VM_BUDGET: VmBudget = VmBudget {
        memory_bytes: 512 * MIB,
        root_bytes: 8 * MIB,
        jobs: 1,
    };

    fn test_identity() -> RuntimeIdentity {
        if geteuid().is_root() {
            RuntimeIdentity::Nobody { groups: None }
        } else {
            RuntimeIdentity::Current
        }
    }

    fn test_launcher(
        group: Option<&Path>,
        status: &LaunchStatus,
        program: impl AsRef<std::ffi::OsStr>,
    ) -> Result<Process> {
        let mut command = launcher_command(group, status, &test_identity(), [None; 5]);
        command.arg(program);
        Process::spawn(&mut command, None)
    }

    #[test]
    fn unprivileged_exec_keeps_pinned_input_but_closes_host_status() -> Result<()> {
        let status = LaunchStatus::new()?;
        let mut input = tempfile::tempfile()?;
        input.write_all(b"pinned input\n")?;
        let mut command = launcher_command(
            None,
            &status,
            &test_identity(),
            [Some(&input), None, None, None, None],
        );
        command.args([
            "/bin/bash",
            "-c",
            r#"(( EUID != 0 )) && [[ ! -e /proc/self/fd/9 ]] &&
                read -r -u 4 payload && [[ "$payload" == 'pinned input' ]]"#,
            "test-qemu",
        ]);
        let mut process = Process::spawn(&mut command, None)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        status.wait_ready(&mut process, &Cancellation::default(), deadline)?;
        assert!(
            process
                .until(deadline)?
                .context("launcher timed out")?
                .success(),
            "{}",
            process.diagnostic()
        );
        Ok(())
    }

    fn local_boot<'a>(run_id: &'a str, architecture: &'a str) -> Boot<'a> {
        Boot::Local {
            start: LocalStart {
                mode: LocalMode::Enter,
                stamp: RootStamp {
                    key: [0; 32],
                    nonce: [0; 16],
                    root_bytes: VM_BUDGET.root_bytes,
                },
                budget: Budget {
                    cpu_limit_millis: 1000,
                    memory_bytes: 256 * MIB,
                    disk_bytes: 4 * MIB,
                    jobs: 1,
                },
                wall_timeout_ms: 5000,
            },
            run_id,
            architecture,
        }
    }

    #[test]
    fn unconfirmed_extractor_exit_preserves_selection_and_requires_drain() {
        let error = selection_failure(
            SelectionError::ExitUnconfirmed {
                selection: Box::new(SelectionError::Canceled),
                cleanup: ReapError::new(anyhow!("extractor still running")),
            }
            .into(),
        );

        assert!(error.is::<ReapError>());
        assert_eq!(
            error.downcast_ref::<BootError>().map(|error| error.stage),
            Some(BootStage::Select)
        );
        assert!(error.chain().any(|cause| matches!(
            cause.downcast_ref::<SelectionError>(),
            Some(SelectionError::ExitUnconfirmed { selection, .. })
                if matches!(selection.as_ref(), SelectionError::Canceled)
        )));
    }

    #[test]
    fn direct_kvm_argv_uses_native_machine_and_uart_on_both_architectures() -> Result<()> {
        let kernel = tempfile::tempfile()?;
        let initrd = tempfile::tempfile()?;
        for (architecture, binary, model, uart) in [
            ("x86_64", "/usr/bin/qemu-system-x86_64", "q35", "ttyS0"),
            (
                "aarch64",
                "/usr/bin/qemu-system-aarch64",
                "virt,gic-version=host",
                "ttyAMA0",
            ),
        ] {
            let machine = Machine::for_architecture(architecture).context("native machine")?;
            let status = LaunchStatus::new()?;
            let command = native_command(
                &machine,
                [Some(&kernel), Some(&initrd), None, None, None],
                None,
                &status,
                &test_identity(),
                17,
                VM_BUDGET,
            );
            let args: Vec<_> = command.get_args().collect();
            let qemu = args
                .iter()
                .position(|value| *value == binary)
                .context("missing native QEMU executable")?;
            let args = &args[qemu + 1..];
            for (flag, value) in [
                ("-machine", model),
                ("-accel", "kvm"),
                ("-cpu", "host"),
                ("-vga", "none"),
                ("-nic", "none"),
                ("-monitor", "none"),
                ("-device", "vhost-vsock-pci,guest-cid=17"),
            ] {
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == flag && pair[1] == value),
                    "{architecture}: missing {flag} {value}"
                );
            }
            for (flag, path) in [
                ("-kernel", "/proc/self/fd/4"),
                ("-initrd", "/proc/self/fd/5"),
            ] {
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == flag && pair[1] == path)
                );
            }
            for flag in ["-no-user-config", "-nodefaults", "-no-reboot", "-nographic"] {
                assert!(args.iter().any(|value| *value == flag), "missing {flag}");
            }
            for flag in ["-bios", "-pflash", "-qmp", "-S", "tcg"] {
                assert!(args.iter().all(|value| *value != flag), "unexpected {flag}");
            }
            let append = boot_arguments(
                &machine,
                &local_boot("local-test", architecture),
                [1024, 1025, 1026],
            );
            assert_eq!(
                append,
                format!(
                    "rdinit=/obsr/runner panic=0 noresume quiet loglevel=3 console={uart} obsr.run=local-test obsr.vsock=1024,1025,1026 obsr.local=enter"
                )
            );
        }
        Ok(())
    }

    #[test]
    fn handshake_timeout_reaps_qemu_without_latching_a_wall_timeout() -> Result<()> {
        let sockets = tempfile::tempdir()?;
        let listeners = Listeners::bind_each(|index| {
            let address = SockAddr::unix(sockets.path().join(index.to_string()))?;
            let socket = Socket::new(address.domain(), Type::STREAM, None)?;
            socket.bind(&address)?;
            Ok(socket)
        })?;
        let scratch = tempfile::tempdir()?;
        let scratch_path = scratch.path().to_owned();
        let mut command = Command::new("/bin/cat");
        command.stdin(Stdio::piped());
        let process = Process::spawn(&mut command, Some(scratch))?;
        let cancellation = Cancellation::default();
        let stage = Cell::new(BootStage::Launch);
        let deadlines = Deadlines::new(Duration::from_secs(5), Duration::from_millis(10))?;
        let boot = local_boot("local-timeout", "x86_64");
        let secret = Secret::new([0; SECRET_LEN]);
        let result = authenticate_process(
            process,
            &cancellation,
            &deadlines,
            &stage,
            &LaunchStatus::new()?,
            |heartbeat| {
                listeners.authenticate(17, boot, &secret, deadlines.boot, &stage, heartbeat)
            },
        );
        let error = result
            .err()
            .context("silent VM unexpectedly authenticated")?;
        assert_eq!(
            error.downcast_ref::<BootError>().map(|error| error.stage),
            Some(BootStage::Authenticate)
        );
        assert!(format!("{error:#}").contains("authentication timed out"));
        assert!(cancellation.reason().is_none());
        assert!(!error.is::<HostBootError>());
        assert!(!error.is::<ReapError>());
        assert!(!scratch_path.exists(), "scratch outlived a reaped process");
        Ok(())
    }

    #[test]
    fn early_exit_has_no_host_blame_and_lease_expiry_takes_priority() -> Result<()> {
        let launcher = LaunchStatus::new()?;
        let mut process = test_launcher(None, &launcher, "/bin/false")?;
        let wall = Instant::now() + Duration::from_secs(2);
        let cancellation = Cancellation::default();
        launcher.wait_ready(&mut process, &cancellation, wall)?;
        assert!(process.until(wall)?.is_some());
        let exit = boot_alive(&mut process, &cancellation, &launcher)
            .expect_err("a stopped guest cannot accept lanes");
        assert!(!exit.is::<BootError>());
        assert!(!exit.is::<HostBootError>());
        assert!(exit.to_string().contains("before the boot handshake"));
        cancellation.stop(StopReason::LeaseExpired);
        let stopped = boot_alive(&mut process, &cancellation, &launcher)
            .expect_err("lease expiry must stop boot");
        assert!(stopped.to_string().contains("boot canceled"));
        Ok(())
    }

    #[test]
    fn launcher_reports_cgroup_and_exec_failures_as_launch() -> Result<()> {
        let group = tempfile::tempdir()?;
        // A directory at cgroup.procs cannot be opened for writing.
        fs::create_dir(group.path().join("cgroup.procs"))?;
        let missing = group.path().join("missing-qemu");
        for (group, program, message) in [
            (
                Some(group.path()),
                Path::new("/bin/true"),
                "delegated cgroup",
            ),
            (None, missing.as_path(), "execute QEMU"),
        ] {
            let launcher = LaunchStatus::new()?;
            let mut process = test_launcher(group, &launcher, program)?;
            let cancellation = Cancellation::default();
            let deadline = Instant::now() + Duration::from_secs(2);
            let result = launcher
                .wait_ready(&mut process, &cancellation, deadline)
                .and_then(|()| {
                    assert!(process.until(deadline)?.is_some());
                    boot_alive(&mut process, &cancellation, &launcher)
                });
            let error = result.expect_err("invalid launcher setup cannot proceed");
            assert_eq!(
                error.downcast_ref::<BootError>().map(|error| error.stage),
                Some(BootStage::Launch)
            );
            assert!(error.is::<HostBootError>());
            assert!(format!("{error:#}").contains(message));
        }
        Ok(())
    }

    #[test]
    fn interrupt_during_authentication_reaps_qemu_before_return() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let scratch_path = scratch.path().to_owned();
        let process = Process::spawn(
            Command::new("/bin/cat").stdin(Stdio::piped()),
            Some(scratch),
        )?;
        let cancellation = Cancellation::default();
        let stage = Cell::new(BootStage::Launch);
        let deadlines = Deadlines::new(Duration::from_secs(5), Duration::from_secs(2))?;
        let result = authenticate_process(
            process,
            &cancellation,
            &deadlines,
            &stage,
            &LaunchStatus::new()?,
            |heartbeat| {
                heartbeat()?;
                cancellation.stop(StopReason::Canceled);
                heartbeat()?;
                unreachable!("a canceled VM cannot keep authenticating");
            },
        );
        let error = result.err().context("interrupted VM authenticated")?;
        assert!(format!("{error:#}").contains("boot canceled"));
        assert!(!error.is::<ReapError>());
        assert!(!scratch_path.exists());
        Ok(())
    }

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
    fn concurrent_service_scratch_disks_stay_sparse() -> Result<()> {
        const ROOTS: usize = 24;
        const BYTES: u64 = 60 * 1024 * MIB;
        let run_dir = tempfile::tempdir()?;
        let mut roots = Vec::with_capacity(ROOTS);
        for _ in 0..ROOTS {
            let (directory, root) = scratch_disk(run_dir.path(), BYTES)?;
            let initial = root.metadata()?;
            assert_eq!(initial.len(), BYTES);
            assert_eq!(initial.blocks(), 0);
            let mut sector = [0xff; SECTOR as usize];
            root.read_exact_at(&mut sector, 0)?;
            assert_eq!(sector, [0; SECTOR as usize]);
            roots.push((directory, root));
        }

        let data = [0xab; 4096];
        let mut allocated_blocks = 0;
        for (_, root) in &roots {
            root.write_all_at(&data, MIB)?;
            root.write_all_at(&data, BYTES / 2)?;
            root.sync_all()?;
            let written = root.metadata()?;
            assert_eq!(written.len(), BYTES);
            assert!(written.blocks() > 0);
            allocated_blocks += written.blocks();
            let mut sector = [0xff; SECTOR as usize];
            root.read_exact_at(&mut sector, BYTES - SECTOR)?;
            assert_eq!(sector, [0; SECTOR as usize]);
        }
        assert!(allocated_blocks * SECTOR < ROOTS as u64 * MIB);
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
