// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{FileExt, FileTypeExt, MetadataExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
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
        open, statvfs,
    },
    io::{FdFlags, fcntl_getfd},
    mount::{
        MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
        mount_remount, unmount,
    },
    net::sockopt::{Timeout, set_socket_timeout},
    process::{geteuid, getuid},
    system::{RebootCommand, reboot},
};

use super::{Outputs, StartContext, isolation, run_session};
use crate::{
    core::{Budget, TrustedProfile},
    driver::read_frame,
    kvm::{GuestConnection, guest_connect, guest_disk},
};

const ROOT: &str = "/buildroot";
const BUILD_CGROUP: &str = "/sys/fs/cgroup/build";
const TOOL_HELPER: &str = "--obsr-build-tool";
const TOOL_READY: u8 = 1;
const BOOT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PRIVATE_FS: MountFlags = MountFlags::NOSUID
    .union(MountFlags::NODEV)
    .union(MountFlags::NOEXEC);

/// Bootstrap a signed initramfs as PID 1 and execute one authenticated KVM build.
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
    let result = mount_boot_filesystems().and_then(|()| run_authenticated(&load_profile()?));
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
    pub(super) fn wrap(&self, command: &Command) -> Option<Command> {
        if matches!(self, Self::Direct) {
            return None;
        }
        let mut helper = Command::new("/init");
        helper.arg(TOOL_HELPER).arg(command.get_program());
        helper.args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            helper.current_dir(directory);
        }
        Some(helper)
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
    ensure!(
        args.next().is_some_and(|arg| arg == TOOL_HELPER),
        "expected the guest build tool mode"
    );
    let program = args.next().context("missing guest build tool path")?;
    ensure!(
        Path::new(&program).is_absolute(),
        "expected an absolute tool path"
    );
    let mut gate = [0_u8];
    std::io::stdin()
        .read_exact(&mut gate)
        .context("wait for guest build cgroup placement")?;
    ensure!(gate == [TOOL_READY], "invalid guest tool start gate");
    // No command or loader supplied to the helper runs before the gate opens.
    // Replace the gate with /dev/null; the supervisor's other FDs are CLOEXEC.
    Err(Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .exec()
        .into())
}

fn mount_boot_filesystems() -> Result<()> {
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
    load_boot_modules()?;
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

fn load_boot_modules() -> Result<()> {
    // These names are registrations, not /sys/module entries: built-in
    // drivers without parameters do not necessarily have a module entry.
    for (module, registration) in [
        ("virtio_pci", "/sys/bus/pci/drivers/virtio-pci"),
        ("virtio_blk", "/sys/bus/virtio/drivers/virtio_blk"),
        (
            "vmw_vsock_virtio_transport",
            "/sys/bus/virtio/drivers/vmw_vsock_virtio_transport",
        ),
        ("ext4", "/sys/fs/ext4"),
    ] {
        let registered = Path::new(registration);
        if registered.try_exists()? {
            continue;
        }
        let status = Command::new("/usr/sbin/modprobe")
            .args(["--config", "/dev/null", "--ignore-install", "--", module])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .with_context(|| format!("load signed guest module {module}"))?;
        ensure!(
            status.success() && registered.try_exists()?,
            "required guest module {module} is unavailable: {status}"
        );
    }
    Ok(())
}

fn run_authenticated(profile: &TrustedProfile) -> Result<()> {
    ensure!(
        profile.isolation == IsolationClass::Kvm && profile.architecture == std::env::consts::ARCH,
        "signed profile must match KVM and the guest architecture"
    );
    let GuestConnection {
        mut control,
        logs,
        artifacts,
        run_id,
        minor,
        ..
    } = guest_connect()?;
    for socket in [&control, &logs, &artifacts] {
        ensure!(
            fcntl_getfd(socket)?.contains(FdFlags::CLOEXEC),
            "guest transport descriptor must be close-on-exec"
        );
    }
    let (objects, object_bytes) = open_block(&guest_disk("obsr-objects")?, OFlags::RDONLY)?;
    let scratch = guest_disk("obsr-root")?;
    set_socket_timeout(&control, Timeout::Send, Some(BOOT_IO_TIMEOUT))?;
    set_socket_timeout(&control, Timeout::Recv, Some(BOOT_IO_TIMEOUT))?;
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
            cgroup: BUILD_CGROUP,
            preflight: |budget, progress: &mut dyn FnMut() -> Result<()>| {
                prepare(&scratch, budget, progress)
            },
        },
    )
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
    scratch: &Path,
    budget: Budget,
    progress: &mut dyn FnMut() -> Result<()>,
) -> Result<ToolLauncher> {
    let procs = setup_cgroup(budget)?;
    let (device, bytes) = open_block(scratch, OFlags::RDWR)?;
    ensure!(
        bytes >= budget.disk_bytes,
        "scratch block capacity cannot cover the usable build budget"
    );
    drop(device);
    format_ext4(scratch, progress)?;
    mount(
        scratch,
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
    ensure!(
        fs.f_bavail
            .checked_mul(fs.f_frsize)
            .is_some_and(|usable| usable >= budget.disk_bytes),
        "ext4 overhead leaves less than the usable build budget"
    );
    for path in ["/buildroot/proc", "/buildroot/dev", "/buildroot/run"] {
        fs::create_dir(path)?;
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
    restrict_privileges()?;
    Ok(ToolLauncher::Guest(procs))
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

fn format_ext4(scratch: &Path, progress: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    let mut child = Command::new("/usr/sbin/mkfs.ext4")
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
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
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

fn restrict_privileges() -> Result<()> {
    let tools = [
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
    restrict_bounding(tools)?;
    let mut supervisor = tools;
    // Poweroff stays available to this process but not to exec'd tools.
    supervisor.add(Cap::SYS_BOOT);
    set_privileges(supervisor)
}

pub(super) fn restrict_control_reader() -> Result<()> {
    // The control reader starts before privileged setup, and seccomp and the
    // capabilities are thread-local. It never needs any of the setup caps.
    restrict_bounding(CapSet::empty())?;
    set_privileges(CapSet::empty())
}

fn restrict_bounding(keep: CapSet) -> Result<()> {
    ambient::clear()?;
    bounding::clear_unknown()?;
    for cap in bounding::probe() - keep {
        bounding::drop(cap)?;
    }
    Ok(())
}

fn set_privileges(caps: CapSet) -> Result<()> {
    CapState {
        effective: caps,
        permitted: caps,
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
fn restrict_vsock() -> Result<()> {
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
fn restrict_vsock() -> Result<()> {
    bail!("unsupported architecture for KVM guest socket isolation")
}
