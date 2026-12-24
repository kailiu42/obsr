//! Host-side evidence for the sandboxed scratch runc gate.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use rustix::fs::{self as rfs, Mode, OFlags};
use rustix::process::{Pid, Signal, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};

use crate::protocol::Role;

/// Root-only Unix socket for the wrapper and node service.
pub const SOCKET: &str = "/run/obsr-scratch/gate.sock";
/// Upper bound on each newline-terminated JSON message on the gate socket.
pub const MESSAGE_LIMIT: usize = 8192;
/// Absolute path prefix for the pinned containerd's Kubernetes task bundles.
pub const BUNDLES: &str = "/run/containerd/io.containerd.runtime.v2.task/k8s.io";
const NSENTER: &str = "/usr/bin/nsenter";
const TARGETS: [(Role, &str); 3] = [
    (Role::D, "/work"),
    (Role::I, "/input"),
    (Role::A, "/output"),
];
const DIRECTORY: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
const BENEATH: rfs::ResolveFlags = rfs::ResolveFlags::BENEATH.union(rfs::ResolveFlags::NO_SYMLINKS);

/// Host hook's identity and evidence for one blocked runc init process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GateRequest {
    /// Full containerd container ID (never a prefix).
    pub container_id: String,
    /// Full containerd sandbox ID.
    pub sandbox_id: String,
    /// CRI name of the gated container.
    pub container_name: String,
    /// CRI Pod namespace.
    pub namespace: String,
    /// CRI Pod name.
    pub pod_name: String,
    /// CRI Pod UID, to be verified against the actual Pod.
    pub pod_uid: String,
    /// Host PID of the blocked init process.
    pub pid: u32,
    /// Kernel process start time in clock ticks since boot.
    pub start_time: u64,
    /// Kernel ID of the mount namespace.
    pub mount_namespace: u64,
    /// Kernel boot ID.
    pub boot_id: String,
    /// Trusted host OCI bundle path.
    pub bundle: PathBuf,
    /// Kernel observations in D, I, A order.
    pub mounts: [MountEvidence; 3],
}

/// Identity, destination, and geometry of an actual mounted filesystem.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MountEvidence {
    /// Reserved volume role.
    pub role: Role,
    /// Absolute path inside the build container.
    pub destination: String,
    /// Boot-unique kernel mount ID.
    pub mount_id: u64,
    /// Kernel block device major.
    pub major: u32,
    /// Kernel block device minor.
    pub minor: u32,
    /// Filesystem fundamental allocation unit.
    pub block_size: u64,
    /// Filesystem advertised total number of allocation units.
    pub blocks: u64,
    /// Whether the mount itself is read-only.
    pub readonly: bool,
}

/// Result of the node service's single-use release transaction.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GateReply {
    /// Whether this exact process and mount set may execute.
    pub allowed: bool,
}

/// Selects the path layout before or after runc pivots into the container root.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MountStage {
    /// runc has attached the mounts and is running its host-side create hook.
    Creating,
    /// runc has pivoted into the container filesystem.
    Running,
}

/// Stage and immutable mount proof sent over the protected Unix socket.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GateCommand {
    /// Creation asks for readiness; running consumes the one-time permit.
    pub stage: MountStage,
    /// Exact blocked process and mount evidence.
    pub request: GateRequest,
}

/// Protected containerd CRI annotations needed to identify the actual Pod.
#[derive(Debug, Deserialize)]
pub struct CriContext {
    /// Sandbox ID set by containerd's CRI plugin.
    #[serde(rename = "io.kubernetes.cri.sandbox-id")]
    pub sandbox_id: String,
    /// Sandbox namespace set by containerd's CRI plugin.
    #[serde(rename = "io.kubernetes.cri.sandbox-namespace")]
    pub namespace: String,
    /// Sandbox name set by containerd's CRI plugin.
    #[serde(rename = "io.kubernetes.cri.sandbox-name")]
    pub pod_name: String,
    /// Sandbox UID set by containerd's CRI plugin.
    #[serde(rename = "io.kubernetes.cri.sandbox-uid")]
    pub pod_uid: String,
    /// Sandbox or application container discriminator.
    #[serde(rename = "io.kubernetes.cri.container-type")]
    pub container_type: String,
    /// Application container name, absent for a sandbox.
    #[serde(rename = "io.kubernetes.cri.container-name")]
    pub container_name: Option<String>,
}

/// Checks that the caller is UID 0 in the host user namespace.
///
/// # Errors
///
/// Returns an error for namespaced root and for callers lacking access to host procfs.
pub fn require_host_root() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root()
            && parse_map_line(fs::read_to_string("/proc/self/uid_map")?.trim())?
                == [0, 0, u32::MAX],
        "scratch gate requires host root"
    );
    Ok(())
}

/// Validates a full containerd CRI ID.
pub fn valid_container_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns the expected readonly flag for a mounted scratch role.
pub fn readonly(container_name: &str, role: Role) -> bool {
    container_name == "build" && role == Role::I
}

/// Observes the actual host-PID process and mounts while runc blocks on its hook.
///
/// # Errors
///
/// Rejects missing, untrusted, or unsupported kernel observations.
pub fn observe(
    container_id: String,
    cri: CriContext,
    pid: u32,
    bundle: PathBuf,
) -> Result<GateRequest> {
    let container_name = cri.container_name.context("missing CRI container name")?;
    check_target(&container_id, &container_name, pid, &bundle)?;
    let process = Process::open(pid)?;
    let (start_time, live) = process.status()?;
    ensure!(live, "runc init has exited");
    let mount_namespace = process.mount_namespace()?;
    let mounts = process.mounts(
        mount_namespace,
        &container_name,
        &bundle,
        MountStage::Creating,
    )?;
    Ok(GateRequest {
        container_id,
        sandbox_id: cri.sandbox_id,
        container_name,
        namespace: cri.namespace,
        pod_name: cri.pod_name,
        pod_uid: cri.pod_uid,
        pid,
        start_time,
        mount_namespace,
        boot_id: boot_id()?,
        bundle,
        mounts,
    })
}

/// Re-observes the exact process and actual mounted devices independently of the hook.
///
/// # Errors
///
/// Rejects a changed boot, reused PID, changed namespace, mount, or filesystem boundary.
pub fn validate_mounts(request: &GateRequest, stage: MountStage) -> Result<()> {
    let process = process_for(request)?;
    ensure!(
        process.mounts(
            request.mount_namespace,
            &request.container_name,
            &request.bundle,
            stage
        )? == request.mounts,
        "scratch mounts no longer match the blocked process's evidence"
    );
    Ok(())
}

/// Reports whether the recorded process is still live, without treating a reused PID as it.
///
/// # Errors
///
/// Returns an error if the live process cannot be identified or its namespace changed.
pub fn is_alive(request: &GateRequest) -> Result<bool> {
    if boot_id()? != request.boot_id {
        return Ok(false);
    }
    let process = match Process::open(request.pid) {
        Ok(process) => process,
        Err(error) if disappeared(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    match process.status() {
        Ok((start, true)) if start == request.start_time => {}
        Ok(_) => return Ok(false),
        Err(error) if disappeared(&error) => return Ok(false),
        Err(error) => return Err(error),
    }
    match process.mount_namespace() {
        Ok(id) => ensure!(
            id == request.mount_namespace,
            "scratch mount namespace changed"
        ),
        Err(error) if disappeared(&error) => return Ok(false),
        Err(error) => return Err(error),
    }
    Ok(true)
}

/// Kills the exact recorded process through a pidfd, never by a reusable PID.
///
/// # Errors
///
/// Returns an error if the process cannot be verified or signaled.
pub fn kill(request: &GateRequest) -> Result<()> {
    if boot_id()? != request.boot_id {
        return Ok(());
    }
    let pid = Pid::from_raw(i32::try_from(request.pid)?).context("missing process PID")?;
    ensure!(pid.as_raw_nonzero().get() > 1, "invalid process PID");
    let handle = match pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(handle) => handle,
        Err(rustix::io::Errno::SRCH) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    // A changed mount namespace is grounds for revocation, not proof that the
    // process is different. Match the boot and process start time independently.
    match Process::open(request.pid).and_then(|process| process.status()) {
        Ok((start, true)) if start == request.start_time => {}
        Ok(_) => return Ok(()),
        Err(error) if disappeared(&error) => return Ok(()),
        Err(error) => return Err(error),
    }
    match pidfd_send_signal(&handle, Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Runs a fixed probe executable with the actual work mount as cwd in the target user namespace.
///
/// # Errors
///
/// Rejects a changed work mount or any inability to create and verify a capability xattr.
pub fn run_probe(request: &GateRequest) -> Result<()> {
    require_host_root()?;
    let process = process_for(request)?;
    let userns = process.file("ns/user", OFlags::RDONLY)?;
    let root = process.root(&request.bundle, MountStage::Creating)?;
    let dir = rfs::openat2(&root, "work", DIRECTORY, Mode::empty(), BENEATH)?;
    let mount_id = request.mounts[0].mount_id;
    ensure!(
        kernel::mount_id(&dir)? == mount_id,
        "work mount changed before xattr probe"
    );
    probe_in_userns(&userns, &dir, mount_id)
}

fn probe_in_userns(userns: &File, dir: &impl AsFd, mount_id: u64) -> Result<()> {
    let inspector = kernel::trusted_inspector()?;
    let parent = std::process::id();
    // nsenter opens both procfs file references before joining the user namespace. Their
    // backing descriptors remain pinned here for the duration of the child invocation.
    // Do not inherit the OCI hook's stdio pipes. runc must be able to reap a timed-out
    // hook without waiting on a stuck probe holding those pipes open.
    let output = Command::new(NSENTER)
        .env_clear()
        .arg(format!("--user=/proc/{parent}/fd/{}", userns.as_raw_fd()))
        .arg(format!(
            "--wd=/proc/{parent}/fd/{}",
            dir.as_fd().as_raw_fd()
        ))
        // Stdin carries the host-verified executable through nsenter without
        // inheriting extra descriptors or checking its unmapped UID after setns.
        .stdin(inspector)
        .arg("--")
        .arg(kernel::PINNED_INSPECTOR)
        .arg("probe-xattr")
        .arg(mount_id.to_string())
        .output()?;
    ensure!(
        output.status.success(),
        "scratch namespaced capability probe: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

fn check_target(id: &str, name: &str, pid: u32, bundle: &Path) -> Result<()> {
    ensure!(
        valid_container_id(id) && matches!(name, "build" | "preflight"),
        "invalid gated container"
    );
    ensure!(pid > 1 && pid <= i32::MAX as u32, "invalid process PID");
    ensure!(
        bundle.as_os_str() == Path::new(BUNDLES).join(id).as_os_str(),
        "unexpected OCI bundle"
    );
    Ok(())
}

fn disappeared(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rustix::io::Errno>()
        .is_some_and(|error| matches!(*error, rustix::io::Errno::NOENT | rustix::io::Errno::SRCH))
        || error.downcast_ref::<io::Error>().is_some_and(|error| {
            let errno = error.raw_os_error();
            errno == Some(rustix::io::Errno::NOENT.raw_os_error())
                || errno == Some(rustix::io::Errno::SRCH.raw_os_error())
        })
}

fn process_for(request: &GateRequest) -> Result<Process> {
    check_target(
        &request.container_id,
        &request.container_name,
        request.pid,
        &request.bundle,
    )?;
    ensure!(boot_id()? == request.boot_id, "scratch boot changed");
    let process = Process::open(request.pid)?;
    let (start, live) = process.status()?;
    ensure!(
        start == request.start_time
            && live
            && process.mount_namespace()? == request.mount_namespace,
        "scratch process identity changed"
    );
    Ok(process)
}

struct Process {
    proc: File,
}

impl Process {
    fn open(pid: u32) -> Result<Self> {
        ensure!(pid > 1 && pid <= i32::MAX as u32, "invalid process PID");
        let proc = rfs::open(format!("/proc/{pid}"), DIRECTORY, Mode::empty())?;
        Ok(Self { proc: proc.into() })
    }

    fn file(&self, path: &str, flags: OFlags) -> Result<File> {
        Ok(rfs::openat(&self.proc, path, flags | OFlags::CLOEXEC, Mode::empty())?.into())
    }

    fn read(&self, path: &str) -> Result<String> {
        let mut contents = String::new();
        self.file(path, OFlags::RDONLY)?
            .take(1024 * 1024 + 1)
            .read_to_string(&mut contents)?;
        ensure!(contents.len() <= 1024 * 1024, "oversized procfs record");
        Ok(contents)
    }

    fn status(&self) -> Result<(u64, bool)> {
        let stat = self.read("stat")?;
        // The process name in parentheses can itself contain spaces and parentheses.
        let (_, data) = stat.rsplit_once(") ").context("malformed proc stat")?;
        let mut fields = data.split_ascii_whitespace();
        let live = !matches!(
            fields.next().context("missing proc stat state")?,
            "Z" | "X" | "x"
        );
        let start_time = fields.nth(18).context("missing proc start time")?.parse()?;
        Ok((start_time, live))
    }

    fn mount_namespace(&self) -> Result<u64> {
        kernel::mount_namespace(&self.file("ns/mnt", OFlags::RDONLY)?)
    }

    fn root(&self, bundle: &Path, stage: MountStage) -> Result<File> {
        // This procfs magic link follows the target process's root and mount namespace.
        let root = self.file("root", DIRECTORY)?;
        if stage == MountStage::Running {
            return Ok(root);
        }
        let root_path = bundle.strip_prefix("/")?.join("rootfs");
        Ok(rfs::openat2(&root, root_path, DIRECTORY, Mode::empty(), BENEATH)?.into())
    }

    fn mounts(
        &self,
        ns: u64,
        container_name: &str,
        bundle: &Path,
        stage: MountStage,
    ) -> Result<[MountEvidence; 3]> {
        let uid = kube_idmap(&self.read("uid_map")?)?;
        let gid = kube_idmap(&self.read("gid_map")?)?;
        let userns = self.file("ns/user", OFlags::RDONLY)?.metadata()?;
        let host_userns = fs::metadata("/proc/self/ns/user")?;
        let mountns = self.file("ns/mnt", OFlags::RDONLY)?.metadata()?;
        let host_mountns = fs::metadata("/proc/1/ns/mnt")?;
        ensure!(
            (userns.dev(), userns.ino()) != (host_userns.dev(), host_userns.ino())
                && (mountns.dev(), mountns.ino()) != (host_mountns.dev(), host_mountns.ino()),
            "host user or mount namespace is not allowed"
        );
        let root = self.root(bundle, stage)?;
        let prefix = if stage == MountStage::Creating {
            bundle.join("rootfs")
        } else {
            PathBuf::from("/")
        };
        let root_id = kernel::mount_id(&root)?;
        kernel::check_root(ns, root_id, prefix.as_os_str())?;
        let mountinfo = self.read("mountinfo")?;
        let measure = |(role, destination): (Role, &str)| -> Result<MountEvidence> {
            let relative = &destination[1..];
            let expected = prefix.join(relative);
            ensure!(
                no_child_mount(&mountinfo, expected.as_os_str()),
                "scratch mount {destination} has a nested mount"
            );
            let fd = rfs::openat2(&root, relative, DIRECTORY, Mode::empty(), BENEATH)?;
            let mount_id = kernel::mount_id(&fd)?;
            let readonly = readonly(container_name, role);
            let (major, minor, block_size, blocks) =
                kernel::measure(&fd, ns, mount_id, expected.as_os_str(), uid, gid, readonly)?;
            Ok(MountEvidence {
                role,
                destination: destination.to_owned(),
                mount_id,
                major,
                minor,
                block_size,
                blocks,
                readonly,
            })
        };
        let observed = [
            measure(TARGETS[0])?,
            measure(TARGETS[1])?,
            measure(TARGETS[2])?,
        ];
        for (index, mount) in observed.iter().enumerate() {
            ensure!(
                observed[..index]
                    .iter()
                    .all(|prior| prior.mount_id != mount.mount_id
                        && (prior.major, prior.minor) != (mount.major, mount.minor)),
                "scratch roles share a mount or block device"
            );
        }
        Ok(observed)
    }
}

fn no_child_mount(mountinfo: &str, path: &OsStr) -> bool {
    mountinfo.lines().all(|line| {
        line.split_ascii_whitespace().nth(4).is_some_and(|point| {
            !point
                .as_bytes()
                .strip_prefix(path.as_bytes())
                .is_some_and(|tail| tail.starts_with(b"/"))
        })
    })
}

fn parse_map_line(line: &str) -> Result<[u32; 3]> {
    let mut fields = line.split_ascii_whitespace();
    let mut ids = [0; 3];
    for id in &mut ids {
        *id = fields.next().context("missing ID map field")?.parse()?;
    }
    ensure!(fields.next().is_none(), "extra ID map fields");
    Ok(ids)
}

fn kube_idmap(map: &str) -> Result<[u32; 3]> {
    let ids = parse_map_line(map.trim())?;
    ensure!(
        ids[0] == 0 && ids[1] != 0 && ids[2] > 399 && ids[1].checked_add(ids[2]).is_some(),
        "not a bounded Kubernetes user namespace map"
    );
    Ok(ids)
}

// The locked rustix lacks statmount and NS_GET_MNTNS_ID and masks unknown statx flags.
// The fixed host executable supplies those UAPI results without introducing Rust FFI.
mod kernel {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::fd::{AsFd, AsRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::process::Command;

    use anyhow::{Context as _, Result, ensure};
    use rustix::fs::{self, Mode, OFlags, ResolveFlags};

    const INSPECTOR: &str = "/usr/local/libexec/obsr-scratch-mount-check";
    pub(super) const PINNED_INSPECTOR: &str = "/proc/self/fd/0";
    const MOUNT_BASIC: u64 = 0x02;
    const SUPER_BASIC: u64 = 0x01;
    const MOUNT_ROOT: u64 = 0x08;
    const MOUNT_POINT: u64 = 0x10;
    const FS_TYPE: u64 = 0x20;
    const SUPPORTED: u64 = 0x1000;
    const UIDMAP: u64 = 0x2000;
    const GIDMAP: u64 = 0x4000;
    const MOUNT_RDONLY: u64 = 0x01;
    const MOUNT_IDMAP: u64 = 0x0010_0000;
    const SUPER_RDONLY: u32 = 0x01;
    const EXT4_MAGIC: u64 = 0xef53;
    const MS_PRIVATE: u64 = 1 << 18;
    const STRINGS_OFFSET: usize = 512;

    struct MountInfo {
        bytes: Vec<u8>,
    }

    impl MountInfo {
        fn get_u32(&self, offset: usize) -> u32 {
            u32::from_ne_bytes(self.bytes[offset..][..4].try_into().unwrap_or_default())
        }

        fn get_u64(&self, offset: usize) -> u64 {
            u64::from_ne_bytes(self.bytes[offset..][..8].try_into().unwrap_or_default())
        }

        fn string(&self, offset: usize) -> Result<&[u8]> {
            let index = self.get_u32(offset) as usize;
            ensure!(index != 0, "empty statmount string index");
            let data = self
                .bytes
                .get(STRINGS_OFFSET + index..)
                .context("invalid statmount string index")?;
            let len = data
                .iter()
                .position(|b| *b == 0)
                .context("unterminated statmount string")?;
            Ok(&data[..len])
        }
    }

    pub(super) fn mount_id(fd: &impl AsFd) -> Result<u64> {
        let bytes = inspect(["mount-id", &fd.as_fd().as_raw_fd().to_string()])?;
        Ok(u64::from_ne_bytes(bytes.as_slice().try_into()?))
    }

    pub(super) fn mount_namespace(fd: &impl AsFd) -> Result<u64> {
        let bytes = inspect(["namespace", &fd.as_fd().as_raw_fd().to_string()])?;
        let id = u64::from_ne_bytes(bytes.as_slice().try_into()?);
        ensure!(id != 0, "missing kernel mount namespace ID");
        Ok(id)
    }

    fn statmount(namespace: u64, mount_id: u64, mask: u64) -> Result<MountInfo> {
        let bytes = inspect([
            "statmount",
            &namespace.to_string(),
            &mount_id.to_string(),
            &mask.to_string(),
        ])?;
        ensure!(
            (STRINGS_OFFSET..=4096).contains(&bytes.len()),
            "invalid statmount record length"
        );
        let response = MountInfo { bytes };
        ensure!(
            response.get_u32(0) as usize == response.bytes.len()
                && response.get_u64(8) & mask == mask
                && response.get_u64(40) == mount_id,
            "kernel did not provide the requested statmount evidence"
        );
        Ok(response)
    }

    fn check_mount(mount: &MountInfo, destination: &OsStr) -> Result<()> {
        ensure!(
            mount.get_u64(72) == MS_PRIVATE && mount.string(108)? == destination.as_bytes(),
            "mount is not private at its exact destination"
        );
        Ok(())
    }

    pub(super) fn check_root(namespace: u64, mount_id: u64, destination: &OsStr) -> Result<()> {
        let stat = statmount(namespace, mount_id, MOUNT_BASIC | MOUNT_POINT | SUPPORTED)?;
        ensure!(
            stat.get_u64(144) & (UIDMAP | GIDMAP) == (UIDMAP | GIDMAP),
            "kernel lacks exact mount UID/GID maps"
        );
        check_mount(&stat, destination)
    }

    pub(super) fn measure(
        fd: &impl AsFd,
        ns: u64,
        mount_id: u64,
        destination: &OsStr,
        uid: [u32; 3],
        gid: [u32; 3],
        readonly: bool,
    ) -> Result<(u32, u32, u64, u64)> {
        let stat = statmount(
            ns,
            mount_id,
            MOUNT_BASIC | SUPER_BASIC | MOUNT_ROOT | MOUNT_POINT | FS_TYPE | UIDMAP | GIDMAP,
        )?;
        check_mount(&stat, destination)?;
        let attr = stat.get_u64(64);
        ensure!(
            stat.string(104)? == b"/"
                && stat.get_u64(24) == EXT4_MAGIC
                && stat.string(36)? == b"ext4"
                && stat.get_u32(32) & SUPER_RDONLY == 0
                && attr & MOUNT_IDMAP != 0
                && (attr & MOUNT_RDONLY != 0) == readonly,
            "scratch mount does not expose the expected ext4 root and readonly state"
        );
        ensure!(
            stat.get_u32(152) == 1
                && stat.get_u32(160) == 1
                && super::parse_map_line(std::str::from_utf8(stat.string(156)?)?)? == uid
                && super::parse_map_line(std::str::from_utf8(stat.string(164)?)?)? == gid,
            "actual mount UID/GID maps differ from the process's user namespace"
        );
        let device = rustix::fs::fstat(fd)?.st_dev;
        let major = rustix::fs::major(device);
        let minor = rustix::fs::minor(device);
        ensure!(
            major != 0 && major == stat.get_u32(16) && minor == stat.get_u32(20),
            "scratch mount device identity differs"
        );

        let fs = rustix::fs::fstatfs(fd)?;
        let block_size = u64::try_from(fs.f_frsize)?;
        ensure!(
            fs.f_type == 0xef53
                && block_size == 4096
                && fs.f_bsize == 4096
                && fs.f_blocks != 0
                && (fs.f_flags & 1 != 0) == readonly
                && block_size.checked_mul(fs.f_blocks).is_some(),
            "scratch filesystem geometry is invalid"
        );
        Ok((major, minor, block_size, fs.f_blocks))
    }

    pub(super) fn trusted_inspector() -> Result<File> {
        let inspector: File = fs::openat2(
            fs::CWD,
            INSPECTOR,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?
        .into();
        let metadata = inspector.metadata()?;
        ensure!(
            metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o6022 == 0,
            "unprotected mount inspector"
        );
        Ok(inspector)
    }

    fn inspect<const N: usize>(args: [&str; N]) -> Result<Vec<u8>> {
        let output = Command::new(PINNED_INSPECTOR)
            .env_clear()
            .stdin(trusted_inspector()?)
            .args(args)
            .output()?;
        if output.status.code() == Some(3) {
            return Err(rustix::io::Errno::NOENT.into());
        }
        ensure!(
            output.status.success(),
            "mount inspector: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(output.stdout)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::io::{BufRead as _, BufReader};
    use std::os::fd::AsRawFd as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use anyhow::{Context as _, Result, ensure};
    use rustix::fs::{self as rfs, Mode, OFlags};
    use rustix::mount::{UnmountFlags, unmount};

    use super::{DIRECTORY, Process, kernel, kube_idmap, no_child_mount, probe_in_userns};

    #[test]
    fn rejects_host_or_ambiguous_namespace_maps() {
        assert!(kube_idmap("0 65536 65536\n").is_ok());
        assert!(kube_idmap("0 0 4294967295\n").is_err());
        assert!(kube_idmap("0 65536 65536\n70000 75000 1000\n").is_err());
        assert!(kube_idmap("0 4294967200 65536").is_err());
    }

    #[test]
    fn rejects_nested_mounts_without_confusing_sibling_names() {
        let work = OsStr::new("/work");
        assert!(no_child_mount(
            "50 49 254:0 / /work rw - ext4 /dev/dm-0 rw\n51 49 1:1 / /workers rw - tmpfs none rw",
            work
        ));
        assert!(!no_child_mount(
            "50 49 254:0 / /work rw - ext4 /dev/dm-0 rw\n51 50 1:1 / /work/overlay rw - tmpfs none rw",
            work
        ));
    }

    // Compile and install deploy/obsr-scratch/mount-check.c exactly as in the
    // deployment README. Build with `cargo test -p obsr-scratch --lib --no-run`,
    // then run the printed test binary on a disposable host:
    // sudo unshare --mount --propagation private /path/to/test-binary \
    //     --ignored --exact gate::tests::real_userns_capability_probe
    // Requires initial-namespace root with CAP_SYS_ADMIN, Linux 6.8+ with
    // user namespaces and idmapped tmpfs with xattrs, and util-linux 2.41+.
    #[test]
    #[ignore = "requires installed inspector, host root, and private mounts with idmapped tmpfs"]
    fn real_userns_capability_probe() -> Result<()> {
        super::require_host_root()?;
        ensure!(
            fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")?,
            "run the test under unshare --mount --propagation private"
        );
        ensure!(
            fs::read_to_string("/proc/self/mountinfo")?
                .lines()
                .all(|line| line.split_once(" - ").is_some_and(|(fields, _)| {
                    !fields
                        .split_ascii_whitespace()
                        .skip(6)
                        .any(|field| field.starts_with("shared:"))
                })),
            "test mount namespace has shared mounts"
        );
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("source");
        let work = fixture.path().join("work");
        fs::create_dir(&source)?;
        fs::create_dir(&work)?;
        let _source = TestMount::new(
            Command::new("/usr/bin/mount")
                .args([
                    "-t",
                    "tmpfs",
                    "-o",
                    "mode=0755,nosuid,nodev,noexec,size=1M",
                    "tmpfs",
                ])
                .arg(&source),
            &source,
        )?;

        let mut child = Command::new("/usr/bin/unshare")
            .args([
                "--user",
                "--map-users=0:65536:65536",
                "--map-groups=0:65536:65536",
                "--setuid=0",
                "--setgid=0",
                "/bin/sh",
                "-c",
                "echo ready; read -r unused || :",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let result: Result<()> = (|| {
            let mut ready = String::new();
            BufReader::new(child.stdout.as_mut().context("missing child stdout")?)
                .read_line(&mut ready)?;
            ensure!(ready == "ready\n", "user namespace did not start");
            let process = Process::open(child.id())?;
            for map in ["uid_map", "gid_map"] {
                assert_eq!(kube_idmap(&process.read(map)?)?, [0, 65536, 65536]);
            }
            let userns = process.file("ns/user", OFlags::RDONLY)?;
            let _work = TestMount::new(
                Command::new("/usr/bin/mount")
                    .args(["--bind", "-o"])
                    .arg(format!(
                        "X-mount.idmap=/proc/{}/fd/{}",
                        std::process::id(),
                        userns.as_raw_fd()
                    ))
                    .arg(&source)
                    .arg(&work),
                &work,
            )?;
            let dir = rfs::open(&work, DIRECTORY, Mode::empty())?;
            let original = rfs::open(&source, DIRECTORY, Mode::empty())?;
            let work_id = kernel::mount_id(&dir)?;
            probe_in_userns(&userns, &dir, work_id)?;

            let original_id = kernel::mount_id(&original)?;
            assert_ne!(
                work_id, original_id,
                "idmapped bind must be a distinct mount"
            );
            let error = probe_in_userns(&userns, &dir, original_id)
                .expect_err("same filesystem via a different mount ID must fail");
            assert!(
                error.to_string().contains("different work mount"),
                "{error}"
            );
            Ok(())
        })();
        drop(child.stdin.take());
        let status = child.wait()?;
        result?;
        ensure!(status.success(), "namespace holder exited with {status}");
        Ok(())
    }

    struct TestMount<'a>(&'a Path);

    impl<'a> TestMount<'a> {
        fn new(command: &mut Command, destination: &'a Path) -> Result<Self> {
            let output = command.output()?;
            ensure!(
                output.status.success(),
                "mount {}: {}",
                destination.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            Ok(Self(destination))
        }
    }

    impl Drop for TestMount<'_> {
        fn drop(&mut self) {
            // Also isolated by the test process's private mount namespace.
            let _ = unmount(self.0, UnmountFlags::DETACH);
        }
    }
}
