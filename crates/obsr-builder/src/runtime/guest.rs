// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{FileExt, FileTypeExt, MetadataExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use capctl::{
    Cap, CapSet, CapState,
    caps::{ambient, bounding},
    prctl,
};
use obsr_proto::builder::v1::IsolationClass;
use rustix::{
    fs::{
        CWD, FileType, Mode, OFlags, fcntl_getfl, fcntl_setfl, major, makedev, minor, mknodat,
        open, statvfs, syncfs,
    },
    io::{FdFlags, fcntl_getfd},
    mount::{
        MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
        mount_remount, unmount,
    },
    net::sockopt::{Timeout, set_socket_timeout},
    process::{Gid, Resource, Uid, chroot, geteuid, getrlimit, getuid, setrlimit, setsid},
    system::{RebootCommand, reboot},
    thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid},
};
use serde::Deserialize;

use super::{
    ALPINE_NOFILE, BUILD_GID, BUILD_UID, Outputs, StartContext, isolation, read_local_start,
    run_session, terminal, terminal_deadline, terminal_exit,
};
use crate::{
    core::{Budget, TrustedProfile},
    driver::read_frame,
    kvm::{GuestConnection, boot_local_mode, guest_connect, guest_disk},
    local::{LocalMode, LocalStart},
};

const ROOT: &str = "/buildroot";
const BUILD_CGROUP: &str = "/sys/fs/cgroup/build";
const GUEST_RUNNER: &str = "/obsr/runner";
const CHROOT: &str = "/usr/bin/chroot";
const TOOL_HELPER: &str = "--obsr-build-tool";
pub(super) const ALPINE_TOOL_HELPER: &str = "--obsr-build-alpine-tool";
pub(super) const PTY_HELPER: &str = "--obsr-build-pty";
const TOOL_READY: u8 = 1;
const BOOT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PRIVATE_FS: MountFlags = MountFlags::NOSUID
    .union(MountFlags::NODEV)
    .union(MountFlags::NOEXEC);

/// Bootstrap the project initramfs as PID 1 for one authenticated KVM session.
///
/// `load_profile` must read only the trusted profile bundled into that initramfs.
/// The guest is powered off after success or failure; it cannot accept another run.
///
/// # Errors
/// Returns an error if PID 1 lacks root privileges or if poweroff fails.
pub fn run_guest(load_profile: impl FnOnce() -> Result<TrustedProfile>) -> Result<()> {
    ensure!(
        getuid().is_root() && geteuid().is_root(),
        "the KVM guest agent requires root PID 1"
    );
    if std::process::id() != 1 {
        let error = exec_build_tool().expect_err("exec cannot return success");
        eprintln!("cannot launch guest build tool: {error:#}");
        std::process::exit(125);
    }
    let result = (|| -> Result<()> {
        let tools = EarlyTools::load()?;
        mount_boot_filesystems(&tools)?;
        let profile = load_profile()?;
        ensure!(
            profile.isolation == IsolationClass::Kvm
                && profile.architecture == std::env::consts::ARCH,
            "boot profile must match KVM and the guest architecture"
        );
        let disks = BootDisks::discover()?;
        run_authenticated(&profile, &tools, disks)
    })();
    if let Err(error) = result {
        eprintln!("guest run failed: {error:#}");
    }
    // A transport or setup error must not leave any descendants running.
    if Path::new("/proc/1/status").exists()
        && let Err(error) = isolation::reap_children()
    {
        eprintln!("guest cleanup failed: {error:#}");
    }
    reboot(RebootCommand::PowerOff).context("power off KVM guest")?;
    bail!("guest poweroff unexpectedly returned")
}

pub(super) enum ToolLauncher {
    Direct,
    Guest(File),
}

impl ToolLauncher {
    pub(super) fn is_guest(&self) -> bool {
        matches!(self, Self::Guest(_))
    }

    pub(super) fn wrap(&self, command: &Command, alpine: bool) -> Option<Command> {
        match (self, alpine) {
            (Self::Direct, false) => None,
            (Self::Direct, true) => {
                Some(Self::wrap_as("/proc/self/exe", command, ALPINE_TOOL_HELPER))
            }
            (Self::Guest(_), false) => Some(Self::wrap_as(GUEST_RUNNER, command, TOOL_HELPER)),
            (Self::Guest(_), true) => {
                Some(Self::wrap_as(GUEST_RUNNER, command, ALPINE_TOOL_HELPER))
            }
        }
    }

    pub(super) fn wrap_pty(&self, command: &Command) -> Command {
        let helper = match self {
            Self::Direct => "/proc/self/exe",
            Self::Guest(_) => GUEST_RUNNER,
        };
        Self::wrap_as(helper, command, PTY_HELPER)
    }

    fn wrap_as(helper: &str, command: &Command, mode: &str) -> Command {
        let mut helper = Command::new(helper);
        helper.arg(mode).arg(command.get_program());
        helper.args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            helper.current_dir(directory);
        }
        helper
    }

    pub(super) fn stdin(&self) -> Stdio {
        match self {
            Self::Direct => Stdio::null(),
            Self::Guest(_) => Stdio::piped(),
        }
    }

    pub(super) fn release(&self, child: &mut Child) -> Result<()> {
        let Self::Guest(procs) = self else {
            return Ok(());
        };
        let pid = child.id().to_string();
        procs
            .write_all_at(pid.as_bytes(), 0)
            .context("attach guest tool to the build cgroup")?;
        child
            .stdin
            .take()
            .context("missing guest tool start gate")?
            .write_all(&[TOOL_READY])
            .context("release guest tool start gate")
    }
}

fn exec_build_tool() -> Result<std::convert::Infallible> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().context("expected the guest build tool mode")?;
    ensure!(
        mode == TOOL_HELPER || mode == ALPINE_TOOL_HELPER || mode == PTY_HELPER,
        "invalid helper mode"
    );
    let program = args.next().context("missing guest build tool path")?;
    ensure!(
        program == CHROOT,
        "guest tools must run inside the build root"
    );
    let mut gate = [0_u8];
    std::io::stdin()
        .read_exact(&mut gate)
        .context("wait for guest build cgroup placement")?;
    ensure!(gate == [TOOL_READY], "invalid guest tool start gate");
    // No command or loader supplied to the helper runs before the gate opens.
    // Replace the gate with the terminal or /dev/null. The supervisor's
    // other FDs are CLOEXEC.
    let stdin = if mode == PTY_HELPER {
        Stdio::from(pty_input()?)
    } else {
        if mode == ALPINE_TOOL_HELPER {
            set_alpine_nofile()?;
        }
        Stdio::null()
    };
    exec_in_buildroot(args, stdin)
}

fn exec_in_buildroot(
    mut args: impl Iterator<Item = OsString>,
    stdin: Stdio,
) -> Result<std::convert::Infallible> {
    let first = args.next().context("missing guest chroot arguments")?;
    let build_user = first == format!("--userspec={BUILD_UID}:{BUILD_GID}").as_str();
    let root = if build_user {
        ensure!(
            args.next()
                .is_some_and(|arg| arg == format!("--groups={BUILD_GID}").as_str()),
            "invalid guest chroot groups"
        );
        args.next().context("missing guest chroot target")?
    } else {
        first
    };
    ensure!(root == ROOT, "invalid guest chroot target");
    let program = args.next().context("missing guest chroot program")?;
    ensure!(
        Path::new(&program).is_absolute(),
        "guest chroot program must be absolute"
    );

    chroot(ROOT).context("enter guest build root")?;
    std::env::set_current_dir("/").context("reset guest chroot working directory")?;
    if build_user {
        // This helper is single-threaded, so thread-local credential changes
        // apply to the entire process before exec.
        let gid = Gid::from_raw(BUILD_GID);
        let uid = Uid::from_raw(BUILD_UID);
        set_thread_groups(&[gid]).context("set guest tool supplementary groups")?;
        set_thread_res_gid(gid, gid, gid).context("set guest tool group ID")?;
        set_thread_res_uid(uid, uid, uid).context("set guest tool user ID")?;
    }
    Err(Command::new(program).args(args).stdin(stdin).exec().into())
}

pub(super) fn exec_alpine_tool(command: &mut Command) -> Result<std::convert::Infallible> {
    ensure!(
        std::process::id() != 1 && Path::new(command.get_program()).is_absolute(),
        "Alpine tool helper requires a child and an absolute executable"
    );
    set_alpine_nofile()?;
    Err(command.stdin(Stdio::null()).exec().into())
}

fn set_alpine_nofile() -> Result<()> {
    let mut limit = getrlimit(Resource::Nofile);
    limit.current = Some(ALPINE_NOFILE);
    setrlimit(Resource::Nofile, limit).context("set Alpine tool nofile limit")
}

pub(super) fn exec_pty(mut command: Command) -> Result<std::convert::Infallible> {
    ensure!(std::process::id() != 1, "PTY tool cannot run as PID 1");
    ensure!(
        Path::new(command.get_program()).is_absolute(),
        "expected an absolute tool path"
    );
    Err(command.stdin(pty_input()?).exec().into())
}

fn pty_input() -> Result<File> {
    setsid().context("create terminal session")?;
    // Opening the PTY slave as a session leader without O_NOCTTY makes it
    // the controlling terminal. This also replaces the guest's cgroup gate.
    let terminal = open(
        "/proc/self/fd/1",
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("open controlling terminal")?;
    Ok(File::from(terminal))
}

fn prepare_boot_mountpoints(initramfs: &Path) -> Result<()> {
    for name in ["proc", "sys", "dev", ROOT.trim_start_matches('/')] {
        let path = initramfs.join(name);
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                ensure!(
                    fs::symlink_metadata(&path)?.is_dir(),
                    "guest mount target {} is not a directory",
                    path.display()
                );
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create guest mount target {}", path.display()));
            }
        }
    }
    Ok(())
}

fn mount_boot_filesystems(tools: &EarlyTools) -> Result<()> {
    // Project initramfs archives need not ship our mount targets.
    prepare_boot_mountpoints(Path::new("/"))?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .context("make guest mounts private")?;
    mount(
        "proc",
        "/proc",
        "proc",
        PRIVATE_FS | MountFlags::RDONLY,
        None,
    )
    .context("mount guest procfs")?;
    mount(
        "sysfs",
        "/sys",
        "sysfs",
        PRIVATE_FS | MountFlags::RDONLY,
        None,
    )
    .context("mount guest sysfs")?;
    mount(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        MountFlags::NOSUID | MountFlags::NOEXEC,
        None,
    )
    .context("mount boot devtmpfs")?;
    load_boot_modules(tools)?;
    ensure!(
        fs::read_to_string("/proc/swaps")?.lines().count() == 1,
        "guest swap must be disabled"
    );
    ensure!(
        fs::read_to_string("/proc/net/dev")?
            .lines()
            .skip(2)
            .all(|line| line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim() == "lo")),
        "guest exposes a non-loopback network interface"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EarlyTools {
    modprobe: Option<PathBuf>,
    modprobe_loader: Option<PathBuf>,
    mkfs_ext4: Option<PathBuf>,
    mkfs_ext4_loader: Option<PathBuf>,
    mkfs_ext4_config: Option<PathBuf>,
    tool_library_path: Option<PathBuf>,
}

impl EarlyTools {
    fn load() -> Result<Self> {
        let tools = fs::read("/obsr/early-tools").context("read guest early tools")?;
        let tools: Self = serde_json::from_slice(&tools).context("decode guest early tools")?;
        for path in [
            &tools.modprobe,
            &tools.modprobe_loader,
            &tools.mkfs_ext4,
            &tools.mkfs_ext4_loader,
            &tools.mkfs_ext4_config,
            &tools.tool_library_path,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                path.is_absolute(),
                "guest early tool path is not absolute: {path:?}"
            );
        }
        ensure!(
            tools.modprobe_loader.is_none() || tools.modprobe.is_some(),
            "guest modprobe loader has no program"
        );
        ensure!(
            (tools.mkfs_ext4_loader.is_none() && tools.mkfs_ext4_config.is_none())
                || tools.mkfs_ext4.is_some(),
            "guest ext4 formatter loader or config has no program"
        );
        Ok(tools)
    }

    fn command(&self, program: &Path, loader: Option<&Path>) -> Result<Command> {
        let mut command = if let Some(loader) = loader {
            let library_path = self
                .tool_library_path
                .as_deref()
                .context("guest early tool loader has no library path")?;
            let mut command = Command::new(loader);
            command
                .args(["--inhibit-cache", "--library-path"])
                .arg(library_path)
                .arg(program);
            command
        } else {
            Command::new(program)
        };
        command
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        Ok(command)
    }
}

fn load_boot_modules(tools: &EarlyTools) -> Result<()> {
    let mut release = None;
    require_boot_drivers(Path::new("/"), |module| {
        let release = match &mut release {
            Some(release) => release,
            slot @ None => slot.insert(kernel_release()?),
        };
        let modprobe = tools
            .modprobe
            .as_deref()
            .with_context(|| format!("guest driver {module} requires modprobe"))?;
        let status = tools
            .command(modprobe, tools.modprobe_loader.as_deref())?
            .args([
                "--config",
                "/dev/null",
                "--ignore-install",
                "--set-version",
                release.as_str(),
                "--",
                module,
            ])
            .status()
            .with_context(|| format!("load guest module {module} for kernel {release}"))?;
        ensure!(
            status.success(),
            "guest module {module} is unavailable for kernel {release}: {status}"
        );
        Ok(())
    })
}

fn kernel_release() -> Result<String> {
    let release =
        fs::read_to_string("/proc/sys/kernel/osrelease").context("read kernel release")?;
    let release = release.trim_end_matches('\n');
    ensure!(
        !release.is_empty()
            && release != "."
            && release != ".."
            && !release
                .bytes()
                .any(|byte| matches!(byte, b'/' | 0) || byte.is_ascii_whitespace()),
        "invalid kernel release"
    );
    Ok(release.to_owned())
}

fn require_boot_drivers(root: &Path, mut load: impl FnMut(&str) -> Result<()>) -> Result<()> {
    // Built-in drivers need not have /sys/module entries. These directories
    // and /proc/filesystems describe the actual driver registrations.
    for (feature, module, registration) in [
        (
            "virtio PCI",
            "virtio_pci",
            Some("sys/bus/pci/drivers/virtio-pci"),
        ),
        (
            "virtio block",
            "virtio_blk",
            Some("sys/bus/virtio/drivers/virtio_blk"),
        ),
        (
            "AF_VSOCK",
            "vmw_vsock_virtio_transport",
            Some("sys/bus/virtio/drivers/vmw_vsock_virtio_transport"),
        ),
        ("ext4", "ext4", None),
    ] {
        let registered = || -> Result<bool> {
            match registration {
                Some(path) => Ok(root.join(path).try_exists()?),
                None => Ok(fs::read_to_string(root.join("proc/filesystems"))?
                    .lines()
                    .any(|line| line.trim() == "ext4")),
            }
        };
        if !registered()? {
            load(module).with_context(|| {
                format!(
                    "project initramfs needs {feature} support: {module} must be built into \
                     the boot kernel or available as a matching module"
                )
            })?;
            ensure!(
                registered()?,
                "required guest driver {module} did not register for {feature}"
            );
        }
    }
    Ok(())
}

struct Scratch {
    path: PathBuf,
    bytes: u64,
}

struct BootDisks {
    auth: File,
    scratch: Scratch,
    session: BootSession,
}

enum BootSession {
    Enter,
    Build {
        local: Option<LocalMode>,
        objects: File,
        object_bytes: u64,
    },
}

impl BootDisks {
    fn discover() -> Result<Self> {
        let local = boot_local_mode()?;

        let (mut auth, _) = open_block(&guest_disk("obsr-auth")?, OFlags::RDONLY)?;
        auth.rewind()?;
        let path = guest_disk("obsr-root")?;
        let (_, bytes) = open_block(&path, OFlags::RDWR)?;
        let session = if local == Some(LocalMode::Enter) {
            BootSession::Enter
        } else {
            let (objects, object_bytes) = open_block(&guest_disk("obsr-objects")?, OFlags::RDONLY)?;
            BootSession::Build {
                local,
                objects,
                object_bytes,
            }
        };
        Ok(Self {
            auth,
            scratch: Scratch { path, bytes },
            session,
        })
    }
}

fn run_authenticated(profile: &TrustedProfile, tools: &EarlyTools, disks: BootDisks) -> Result<()> {
    let BootDisks {
        auth,
        scratch,
        session,
    } = disks;
    let GuestConnection {
        mut control,
        logs,
        artifacts,
        run_id,
        minor,
    } = guest_connect(auth)?;
    for socket in [&control, &logs, &artifacts] {
        ensure!(
            fcntl_getfd(socket)?.contains(FdFlags::CLOEXEC),
            "guest transport descriptor must be close-on-exec"
        );
    }
    set_socket_timeout(&control, Timeout::Send, Some(BOOT_IO_TIMEOUT))?;
    set_socket_timeout(&control, Timeout::Recv, Some(BOOT_IO_TIMEOUT))?;
    let (local, objects, object_bytes) = match session {
        BootSession::Enter => {
            let local = read_local_start(&mut control, LocalMode::Enter)?;
            set_socket_timeout(&control, Timeout::Recv, None)?;
            return run_local_terminal(control, &scratch, profile, tools, local);
        }
        BootSession::Build {
            local,
            objects,
            object_bytes,
        } => (local, objects, object_bytes),
    };
    let local = local
        .map(|mode| read_local_start(&mut control, mode))
        .transpose()?;
    let start = read_frame(&mut control)?;
    ensure!(
        start.run_id == run_id && start.minor == minor && start.seq == 2,
        "invalid Start after authenticated Hello"
    );
    set_socket_timeout(&control, Timeout::Recv, None)?;
    let input = control.try_clone()?;
    for lane in [&logs, &artifacts] {
        fcntl_setfl(lane, fcntl_getfl(lane)? | OFlags::NONBLOCK)?;
    }
    run_session(
        input,
        start,
        Outputs {
            control: &mut control,
            data: Some([logs, artifacts]),
            control_seq: 1,
        },
        StartContext {
            objects: &objects,
            object_bytes,
            root: Path::new(ROOT),
            profile,
            cgroup: Some(BUILD_CGROUP),
            procfs: "/proc",
            local,
            preflight: |budget, arch_install, progress: &mut dyn FnMut() -> Result<()>| {
                prepare(&scratch, tools, budget, local, arch_install, progress)
            },
        },
    )
}

fn run_local_terminal(
    control: File,
    scratch: &Scratch,
    profile: &TrustedProfile,
    tools: &EarlyTools,
    local: LocalStart,
) -> Result<()> {
    let deadline = terminal_deadline(local)?;
    let result = (|| {
        let launcher = prepare(
            scratch,
            tools,
            local.budget,
            Some(local),
            false,
            &mut || {
                ensure!(
                    Instant::now() < deadline,
                    "guest terminal deadline exceeded"
                );
                Ok(())
            },
        )?;
        terminal(
            control.try_clone()?,
            control.try_clone()?,
            Path::new(ROOT),
            profile,
            local.stamp,
            &launcher,
            deadline,
        )
    })();
    isolation::reap_children()?;
    teardown()?;
    terminal_exit(&control, result?)
}

fn open_block(path: &Path, access: OFlags) -> Result<(File, u64)> {
    let file = File::from(open(
        path,
        access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_block_device(),
        "expected a block device"
    );
    let device = metadata.rdev();
    let sysfs = format!("/sys/dev/block/{}:{}/ro", major(device), minor(device));
    let read_only = if access == OFlags::RDONLY { "1" } else { "0" };
    ensure!(
        fs::read_to_string(sysfs)?.trim() == read_only,
        "unexpected kernel read-only setting on {path:?}"
    );
    // Linux's block-device SEEK_END reports the capacity, unlike st_size.
    let bytes = (&file).seek(SeekFrom::End(0))?;
    ensure!(bytes != 0, "empty block device at {path:?}");
    Ok((file, bytes))
}

fn prepare(
    scratch: &Scratch,
    tools: &EarlyTools,
    budget: Budget,
    local: Option<LocalStart>,
    arch_install: bool,
    progress: &mut dyn FnMut() -> Result<()>,
) -> Result<ToolLauncher> {
    let procs = setup_cgroup(budget)?;
    let bytes = scratch.bytes;
    ensure!(
        bytes >= budget.disk_bytes,
        "scratch block capacity cannot cover the usable build budget"
    );
    if let Some(local) = local {
        ensure!(
            bytes == local.stamp.root_bytes,
            "guest block capacity disagrees with the local root stamp"
        );
    }
    let fresh = local.is_none_or(|start| start.mode == LocalMode::Install);
    if fresh {
        format_ext4(tools, &scratch.path, progress)?;
    }
    mount(
        scratch.path.as_path(),
        ROOT,
        "ext4",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"errors=remount-ro"),
    )
    .context("mount scratch ext4")?;
    let fs = statvfs(ROOT)?;
    ensure!(
        fs.f_blocks
            .checked_mul(fs.f_frsize)
            .is_some_and(|size| size > 0 && size <= bytes),
        "ext4 capacity exceeds its backing device"
    );
    if fresh {
        ensure!(
            fs.f_bavail
                .checked_mul(fs.f_frsize)
                .is_some_and(|usable| usable >= budget.disk_bytes),
            "ext4 overhead leaves less than the usable build budget"
        );
    }
    for path in ["/buildroot/proc", "/buildroot/dev", "/buildroot/run"] {
        if fresh {
            fs::create_dir(path)?;
        } else {
            ensure!(
                fs::symlink_metadata(path)?.is_dir(),
                "invalid mount target {path}"
            );
        }
    }
    mount(
        "proc",
        "/buildroot/proc",
        "proc",
        PRIVATE_FS | MountFlags::RDONLY,
        None,
    )?;
    mount_devices("/buildroot/dev", true)?;
    mount(
        "tmpfs",
        "/buildroot/run",
        "tmpfs",
        PRIVATE_FS,
        Some(c"size=16M,mode=0755"),
    )?;

    // Block devices are required only during setup. Keep their open handles
    // private and remove their names from the tooling filesystem as well.
    unmount("/dev", UnmountFlags::DETACH)?;
    mount_devices("/dev", false)?;
    mount_remount(
        "/",
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        c"",
    )
    .context("make guest tooling mount read-only")?;
    restrict_privileges(local.is_some(), arch_install)?;
    Ok(ToolLauncher::Guest(procs))
}

pub(super) fn teardown() -> Result<()> {
    let previous = CapState::get_current()?;
    let mut caps = previous;
    // This capability was removed from the bounding set. It can only be
    // recovered by the supervisor, never by the helper or an exec'd tool.
    caps.effective.add(Cap::SYS_ADMIN);
    caps.set_current()?;
    let result = unmount_root();
    previous.set_current()?;
    result
}

fn unmount_root() -> Result<()> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mounted = |path| {
        mounts
            .lines()
            .any(|line| line.split_ascii_whitespace().nth(4) == Some(path))
    };
    for path in [
        "/buildroot/dev/pts",
        "/buildroot/dev/shm",
        "/buildroot/dev",
        "/buildroot/proc",
        "/buildroot/run",
    ] {
        if mounted(path) {
            unmount(path, UnmountFlags::empty()).with_context(|| format!("unmount {path}"))?;
        }
    }
    if mounted(ROOT) {
        syncfs(File::open(ROOT)?).context("flush guest buildroot")?;
        unmount(ROOT, UnmountFlags::empty()).context("cleanly unmount guest buildroot")?;
    }
    Ok(())
}

fn setup_cgroup(budget: Budget) -> Result<File> {
    mount("cgroup2", isolation::CGROUP, "cgroup2", PRIVATE_FS, None)
        .context("mount guest cgroup v2")?;
    let parent = Path::new(isolation::CGROUP);
    fs::write(parent.join("cgroup.subtree_control"), "+cpu +memory +pids")
        .context("enable guest CPU, memory and PID controllers")?;
    fs::create_dir(BUILD_CGROUP)?;
    let cgroup = Path::new(BUILD_CGROUP);
    let quota = budget
        .cpu_limit_millis
        .checked_mul(100)
        .context("CPU quota overflow")?;
    fs::write(cgroup.join("cpu.max"), format!("{quota} 100000"))?;
    fs::write(cgroup.join("memory.max"), budget.memory_bytes.to_string())?;
    fs::write(cgroup.join("memory.swap.max"), "0")?;
    // An OOM terminates the whole tool invocation, not the supervisor.
    fs::write(cgroup.join("memory.oom.group"), "1")?;
    fs::write(cgroup.join("pids.max"), "4096")?;
    ensure!(
        fs::read_to_string("/proc/self/cgroup")?.trim() == "0::/",
        "guest supervisor must stay outside the build cgroup"
    );
    let procs = File::from(open(
        cgroup.join("cgroup.procs"),
        OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    // Preserve a writable handle only in the supervisor. Bind an overmount
    // so tools see a read-only hierarchy even before entering the chroot.
    mount_bind(isolation::CGROUP, isolation::CGROUP)?;
    mount_remount(
        isolation::CGROUP,
        MountFlags::BIND | PRIVATE_FS | MountFlags::RDONLY,
        c"",
    )?;
    Ok(procs)
}

fn format_ext4(
    tools: &EarlyTools,
    scratch: &Path,
    progress: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let mkfs = tools
        .mkfs_ext4
        .as_deref()
        .context("fresh guest root requires mkfs.ext4")?;
    let mut command = tools.command(mkfs, tools.mkfs_ext4_loader.as_deref())?;
    if let Some(config) = &tools.mkfs_ext4_config {
        command.env("MKE2FS_CONFIG", config);
    }
    let mut child = command
        .args([
            "-q",
            "-F",
            "-m",
            "0",
            "-E",
            "lazy_itable_init=1,lazy_journal_init=1",
            "--",
        ])
        .arg(scratch)
        .spawn()
        .context("launch trusted ext4 formatter")?;
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "guest ext4 formatter failed: {status}");
            return Ok(());
        }
        progress()?;
        thread::sleep(Duration::from_millis(10));
    }
}

fn mount_devices(path: &str, build_root: bool) -> Result<()> {
    let device_flags = MountFlags::NOSUID | MountFlags::NOEXEC;
    mount(
        "tmpfs",
        path,
        "tmpfs",
        device_flags,
        Some(c"size=1M,mode=0755"),
    )?;
    let path = Path::new(path);
    for (name, maj, min) in isolation::DEVICES {
        let node = path.join(name);
        mknodat(
            CWD,
            &node,
            FileType::CharacterDevice,
            Mode::RUSR | Mode::WUSR,
            makedev(maj, min),
        )?;
        fs::set_permissions(node, fs::Permissions::from_mode(0o666))?;
    }
    if build_root {
        let pts = path.join("pts");
        let shm = path.join("shm");
        fs::create_dir(&pts)?;
        fs::create_dir(&shm)?;
        mount(
            "devpts",
            &pts,
            "devpts",
            device_flags,
            Some(c"newinstance,ptmxmode=0666,mode=0620"),
        )?;
        mount(
            "tmpfs",
            &shm,
            "tmpfs",
            PRIVATE_FS,
            Some(c"size=16M,mode=1777"),
        )?;
        symlink("pts/ptmx", path.join("ptmx"))?;
        symlink("/proc/self/fd", path.join("fd"))?;
        for (name, fd) in [("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")] {
            symlink(fd, path.join(name))?;
        }
    } else {
        mount_remount(
            path,
            MountFlags::BIND | device_flags | MountFlags::RDONLY,
            c"",
        )?;
    }
    Ok(())
}

fn restrict_privileges(local: bool, arch_install: bool) -> Result<()> {
    let mut tools: CapSet = [
        Cap::CHOWN,
        Cap::DAC_OVERRIDE,
        Cap::FOWNER,
        Cap::KILL,
        Cap::SETGID,
        Cap::SETUID,
        Cap::SYS_CHROOT,
    ]
    .into_iter()
    .collect();
    if arch_install {
        tools.add(Cap::SETFCAP);
    }
    restrict_bounding(tools)?;
    let mut supervisor = tools;
    // Poweroff stays available to this process but not to exec'd tools.
    supervisor.add(Cap::SYS_BOOT);
    let mut permitted = supervisor;
    if local {
        // Teardown needs mount privileges only after descendants are gone.
        permitted.add(Cap::SYS_ADMIN);
    }
    set_privileges(supervisor, permitted)
}

pub(super) fn restrict_control_reader() -> Result<()> {
    // The control reader starts before privileged setup, and seccomp and the
    // capabilities are thread-local. It never needs any of the setup caps.
    restrict_bounding(CapSet::empty())?;
    set_privileges(CapSet::empty(), CapSet::empty())
}

fn restrict_bounding(keep: CapSet) -> Result<()> {
    ambient::clear()?;
    bounding::clear_unknown()?;
    for cap in bounding::probe() - keep {
        bounding::drop(cap)?;
    }
    Ok(())
}

fn set_privileges(effective: CapSet, permitted: CapSet) -> Result<()> {
    CapState {
        effective,
        permitted,
        inheritable: CapSet::empty(),
    }
    .set_current()?;
    prctl::set_no_new_privs()?;
    restrict_vsock()
}

#[cfg(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn restrict_vsock() -> Result<()> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };

    // RPM tools can use Unix sockets but cannot open another connection into
    // the host. Deny io_uring as well, since it can create sockets asynchronously.
    let vsock = SeccompRule::new(vec![SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_VSOCK as u64,
    )?])?;
    let rules = [
        (libc::SYS_socket, vec![vsock]),
        (libc::SYS_io_uring_setup, Vec::new()),
    ];
    // On x86 the x32 ABI can present the same architecture tag with a marked
    // syscall number; apply the same rules to those numbers too.
    let mut calls = std::collections::BTreeMap::new();
    for (number, rule) in rules {
        if cfg!(target_arch = "x86_64") {
            calls.insert(number | (1 << 30), rule.clone());
        }
        calls.insert(number, rule);
    }
    let filter: BpfProgram = SeccompFilter::new(
        calls,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&filter)?;
    Ok(())
}

#[cfg(not(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub(super) fn restrict_vsock() -> Result<()> {
    bail!("unsupported architecture for KVM guest socket isolation")
}

#[cfg(test)]
mod tests {
    use super::{prepare_boot_mountpoints, require_boot_drivers};
    use anyhow::{Result, bail};
    use std::{fs, os::unix::fs::symlink, path::Path};

    #[test]
    fn prepares_missing_guest_mountpoints_without_replacing_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let sys = root.path().join("sys");
        fs::create_dir(&sys)?;
        fs::write(sys.join("marker"), b"project initramfs")?;

        prepare_boot_mountpoints(root.path())?;

        for name in ["proc", "sys", "dev", "buildroot"] {
            assert!(fs::symlink_metadata(root.path().join(name))?.is_dir());
        }
        assert_eq!(fs::read(sys.join("marker"))?, b"project initramfs");
        Ok(())
    }

    #[test]
    fn rejects_non_directory_guest_mountpoints_without_following_links() -> Result<()> {
        for name in ["proc", "sys", "dev", "buildroot"] {
            for kind in ["file", "symlink", "dangling"] {
                let root = tempfile::tempdir()?;
                let conflict = root.path().join(name);
                let elsewhere = root.path().join("elsewhere");
                match kind {
                    "file" => fs::write(&conflict, b"keep")?,
                    "symlink" => {
                        fs::create_dir(&elsewhere)?;
                        symlink(&elsewhere, &conflict)?;
                    }
                    _ => symlink(&elsewhere, &conflict)?,
                }

                let error = prepare_boot_mountpoints(root.path()).unwrap_err();

                assert_eq!(
                    error.to_string(),
                    format!(
                        "guest mount target {} is not a directory",
                        conflict.display()
                    )
                );
                if kind == "file" {
                    assert_eq!(fs::read(&conflict)?, b"keep");
                } else {
                    assert_eq!(fs::read_link(&conflict)?, elsewhere);
                    assert_eq!(elsewhere.exists(), kind == "symlink");
                }
            }
        }
        Ok(())
    }

    fn registered_drivers(root: &Path) -> Result<()> {
        for path in [
            "sys/bus/pci/drivers/virtio-pci",
            "sys/bus/virtio/drivers/virtio_blk",
            "sys/bus/virtio/drivers/vmw_vsock_virtio_transport",
            "proc",
        ] {
            fs::create_dir_all(root.join(path))?;
        }
        fs::write(root.join("proc/filesystems"), "nodev\tsysfs\n\text4\n")?;
        Ok(())
    }

    #[test]
    fn registered_drivers_do_not_need_a_module_tree() -> Result<()> {
        let root = tempfile::tempdir()?;
        registered_drivers(root.path())?;
        require_boot_drivers(root.path(), |module| {
            bail!("built-in driver unexpectedly required loading {module}")
        })
    }

    #[test]
    fn missing_driver_must_register_after_loading() -> Result<()> {
        let root = tempfile::tempdir()?;
        registered_drivers(root.path())?;
        let registration = root.path().join("sys/bus/virtio/drivers/virtio_blk");
        fs::remove_dir(&registration)?;

        let error = require_boot_drivers(root.path(), |_| Ok(())).unwrap_err();
        assert!(error.to_string().contains("virtio_blk did not register"));
        require_boot_drivers(root.path(), |module| {
            assert_eq!(module, "virtio_blk");
            fs::create_dir(&registration)?;
            Ok(())
        })
    }
}
