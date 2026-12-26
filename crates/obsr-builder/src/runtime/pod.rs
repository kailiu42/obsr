// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    env,
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::Command,
    str::FromStr,
};

use anyhow::{Context, Result, bail, ensure};
use capctl::{Cap, CapSet, CapState, caps::ambient};
use obsr_proto::builder::{PROTOCOL_MINOR, v1::IsolationClass};
use rustix::{
    fs::{
        Mode, OFlags, StatVfsMountFlags, XattrFlags, fgetxattr, fsetxattr, major, minor, open,
        statvfs,
    },
    mount::{MountFlags, UnmountFlags, mount, mount_bind, unmount},
    process::{Resource, geteuid, getrlimit},
};

use super::{BUILD_GID, BUILD_UID, Outputs, StartContext, guest, isolation, run_session};
use crate::{
    core::{Budget, TrustedProfile},
    driver::read_frame,
};

const WORK: &str = "/work";
const INPUT: &str = "/input";
const OUTPUT: &str = "/output";
const ROOT: &str = "/work/.mount";
const PROC: &str = "/work/.mount/proc";
const PROC_STATUS: &str = "/work/.mount/proc/self/status";
const STATUS_TOOL: &str = "/usr/bin/cat";
const PROBE_DIR: &str = "/work/.mount/.filecap-probe";
const PROBE_TOOL: &str = "/work/.mount/.filecap-probe/status";
pub(super) const PROBE_ARG: &str = "--obsr-pod-filecap";
const BLOCK: u64 = 4096;
// VFS revision 2, effective flag, CAP_CHOWN in permitted, no inheritable bits.
const FILE_CAP: [u8; 20] = [1, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const PRIVATE_FS: MountFlags = MountFlags::NOSUID
    .union(MountFlags::NODEV)
    .union(MountFlags::NOEXEC);

/// Exit status reserved for the trusted runner's native Pod preflight refusal.
pub const POD_PREFLIGHT_EXIT_CODE: i32 = 79;

/// The native Pod runner could not establish its required isolation.
#[derive(Debug, thiserror::Error)]
#[error("native Pod preflight refused: {0:#}")]
pub struct PodPreflightError(#[source] anyhow::Error);

/// Platform runtime pinned by the trusted Pod launcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PodRuntime {
    /// An idmapped ext4 filesystem in the dedicated Pod user namespace.
    Userns,
    /// An ext4 device mounted by the dedicated Kata guest agent.
    Kata,
}

impl PodRuntime {
    /// Return the framed runtime's expected execution profile class.
    #[must_use]
    pub const fn isolation(self) -> IsolationClass {
        match self {
            Self::Userns => IsolationClass::Container,
            Self::Kata => IsolationClass::Kata,
        }
    }
}

impl FromStr for PodRuntime {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "userns" => Ok(Self::Userns),
            "kata" => Ok(Self::Kata),
            _ => bail!("expected Pod runtime userns or kata"),
        }
    }
}

/// Run the native Pod builder as PID 1 with framed input and output on private pipes.
///
/// The launcher must create fresh mount, PID and network namespaces, preserve
/// `/work` as cwd, and supply the trusted profile and D's usable bytes from the
/// reservation. The host/guest gate, not the runner, attests device identity.
///
/// # Errors
/// Returns [`PodPreflightError`] for mismatched launch evidence, scratch or isolation.
/// Errors handling Start, the session or its output are not preflight refusals.
pub fn run_pod(runtime: PodRuntime, grant: u64, profile: &TrustedProfile) -> Result<()> {
    let cgroup = prepare_build(runtime, grant, profile).map_err(PodPreflightError)?;
    let objects = File::from(open(
        "/input/objects",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = objects.metadata()?;
    ensure!(meta.is_file(), "invalid object table file");
    let mut input = io::stdin();
    let frame = read_frame(&mut input)?;
    ensure!(
        frame.seq == 1 && frame.minor == PROTOCOL_MINOR,
        "unexpected Start frame"
    );
    run_session(
        input,
        frame,
        Outputs {
            control: &mut io::stdout().lock(),
            data: None,
            control_seq: 0,
        },
        StartContext {
            objects: &objects,
            object_bytes: meta.len(),
            root: Path::new(ROOT),
            profile,
            cgroup: cgroup.as_deref(),
            procfs: PROC,
            local: None,
            preflight: |budget: Budget, arch_install, _: &mut dyn FnMut() -> Result<()>| {
                ensure!(
                    budget.disk_bytes == grant,
                    "Start disk ceiling differs from grant"
                );
                if let Some(cgroup) = cgroup.as_deref() {
                    check_cgroup(cgroup, budget)?;
                }
                drop_setup_capabilities(arch_install)?;
                Ok(guest::ToolLauncher::Direct)
            },
        },
    )
}

fn prepare_build(
    runtime: PodRuntime,
    grant: u64,
    profile: &TrustedProfile,
) -> Result<Option<String>> {
    ensure!(
        runtime.isolation() == profile.isolation,
        "mismatched Pod runner execution profile"
    );
    prepare(runtime, grant, Launch::Build)
}

/// Check a pinned, credential-free Pod sandbox without reading a Start or running RPM.
///
/// # Errors
/// Rejects invalid scratch volumes, isolation, or missing file-capability semantics.
pub fn run_pod_preflight(runtime: PodRuntime, grant: u64) -> Result<()> {
    prepare(runtime, grant, Launch::Preflight)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Launch {
    Build,
    Preflight,
}

fn prepare(runtime: PodRuntime, grant: u64, launch: Launch) -> Result<Option<String>> {
    ensure!(
        std::process::id() == 1 && geteuid().is_root() && env::current_dir()? == Path::new(WORK),
        "Pod builder requires namespaced PID 1, root setup and /work as cwd"
    );
    for kind in ["mnt", "net"] {
        ensure!(
            fs::read_link(format!("/proc/self/ns/{kind}"))?
                != fs::read_link(format!("/proc/1/ns/{kind}"))?,
            "Pod builder has no private {kind} namespace"
        );
    }
    check_descriptors(launch)?;
    let network = fs::read_to_string("/proc/self/net/dev")?;
    let mut interfaces = network.lines().skip(2);
    ensure!(
        interfaces
            .next()
            .and_then(|line| line.split_once(':'))
            .is_some_and(|(name, _)| name.trim() == "lo")
            && interfaces.next().is_none()
            && fs::read_to_string("/proc/self/net/route")?.lines().count() <= 1,
        "Pod builder network is not loopback-only"
    );
    check_profile(runtime)?;
    for path in [
        "/ticket",
        "/job",
        "/var/run/secrets/kubernetes.io/serviceaccount",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => bail!("unexpected credential or controller volume at {path}"),
            Err(error) => return Err(error).with_context(|| format!("check {path}")),
        }
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    check_scratch_mounts(
        &mounts,
        runtime == PodRuntime::Kata || launch == Launch::Build,
    )?;
    let cgroup = unified_cgroup(&mounts)?;
    ensure!(
        cgroup.is_some() || runtime == PodRuntime::Kata,
        "missing task cgroup v2"
    );
    // Keep driver-owned staging outside the runner's view. The detached mount
    // stays available to the driver in the parent mount namespace.
    unmount(OUTPUT, UnmountFlags::empty()).context("hide verified output staging from runner")?;

    fs::create_dir(ROOT).context("create fresh Pod build root")?;
    let root = owned_dir(ROOT)?;
    ensure!(
        root.dev() == owned_dir(WORK)?.dev(),
        "build root is not on the checked work filesystem"
    );
    let stat = statvfs(ROOT)?;
    ensure!(
        stat.f_frsize == BLOCK
            && stat.f_bsize == BLOCK
            && stat.f_blocks != 0
            && stat.f_files != 0
            && stat.f_flag.contains(StatVfsMountFlags::NODEV)
            && !stat.f_flag.intersects(
                StatVfsMountFlags::RDONLY | StatVfsMountFlags::NOSUID | StatVfsMountFlags::NOEXEC
            )
            && stat.f_blocks.checked_mul(stat.f_frsize) == Some(grant),
        "actual build root filesystem capacity or flags differ from the approved grant"
    );
    mount_root()?;
    guest::restrict_vsock()?;
    check_file_capability()?;
    // Keep SETFCAP for builds only until Start determines whether Arch needs it.
    drop_setup_capabilities(launch == Launch::Build)?;
    Ok(cgroup)
}

fn check_descriptors(launch: Launch) -> Result<()> {
    // Keep the paths, not DirEntry handles, so the enumeration FD closes.
    let paths = fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    for path in paths {
        let fd: u32 = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid procfs descriptor name")?
            .parse()?;
        ensure!(
            fd <= 2 || fs::read_link(path).is_err_and(|err| err.kind() == io::ErrorKind::NotFound),
            "unexpected inherited Pod descriptor {fd}"
        );
    }
    if launch == Launch::Build {
        for fd in 0..=2 {
            ensure!(
                fs::metadata(format!("/proc/self/fd/{fd}"))?
                    .file_type()
                    .is_fifo(),
                "Pod builder stdio must use private pipes"
            );
        }
    }
    Ok(())
}

fn status_value<'a>(status: &'a str, name: &str) -> Result<&'a str> {
    status
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| (key == name).then(|| value.trim()))
        .with_context(|| format!("missing process status {name}"))
}

fn status_caps(status: &str, name: &str) -> Result<u64> {
    Ok(u64::from_str_radix(status_value(status, name)?, 16)?)
}

// Only capabilities already admitted for the legacy Pod launcher, and no
// inheritable/ambient capabilities. SETPCAP is deliberately not required.
const POD_CAPS: u64 = 0x8024_10fb;
const TOOL_CAPS: u64 = 0x0004_00eb;

fn check_profile(runtime: PodRuntime) -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    ensure!(
        status_value(&status, "NoNewPrivs")? == "1" && status_value(&status, "Seccomp")? == "2",
        "Pod builder requires no-new-privileges and enforced seccomp"
    );
    for name in ["CapPrm", "CapEff", "CapBnd"] {
        ensure!(
            status_caps(&status, name)? & !POD_CAPS == 0,
            "unexpected Pod {name}"
        );
    }
    for name in ["CapInh", "CapAmb"] {
        ensure!(status_caps(&status, name)? == 0, "unexpected Pod {name}");
    }
    match runtime {
        PodRuntime::Userns => {
            for name in ["uid_map", "gid_map"] {
                let map = fs::read_to_string(format!("/proc/self/{name}"))?;
                ensure!(mapped_build_ids(&map), "missing non-host Pod {name}");
            }
            ensure!(
                fs::read_to_string("/proc/self/attr/current")?.trim() == "obsr-pod-build (enforce)",
                "the approved AppArmor profile is not enforcing"
            );
        }
        PodRuntime::Kata => ensure!(
            getrlimit(Resource::Nofile).current == Some(1024),
            "Kata guest soft nofile limit differs from the approved profile"
        ),
    }
    Ok(())
}

fn mapped_build_ids(map: &str) -> bool {
    let mut fields = map.split_ascii_whitespace();
    fields.next() == Some("0")
        && fields
            .next()
            .and_then(|id| id.parse::<u32>().ok())
            .is_some_and(|id| id > 0)
        && fields
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n > BUILD_UID)
        && fields.next().is_none()
}

fn owned_dir(path: &str) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "untrusted directory {path}"
    );
    Ok(meta)
}

fn check_scratch_mounts(mounts: &str, input_ro: bool) -> Result<()> {
    let mut outer = false;
    let roles = [(WORK, false), (INPUT, input_ro), (OUTPUT, false)];
    let mut seen = [false; 3];
    for row in mounts.lines() {
        let (mount, filesystem) = row.split_once(" - ").context("invalid mountinfo")?;
        let mut fields = mount.split_ascii_whitespace().skip(3);
        let root = fields.next().context("missing mount root")?;
        let path = fields.next().context("missing mount target")?;
        let options = fields.next().context("missing mount options")?;
        let has = |option| options.split(',').any(|v| v == option);
        if path == "/" {
            ensure!(!outer && has("ro"), "Pod tooling image must be read-only");
            outer = true;
        } else if let Some(i) = roles.iter().position(|&(target, _)| path == target) {
            let (name, ro) = roles[i];
            ensure!(
                !seen[i]
                    && root == "/"
                    && filesystem.starts_with("ext4 ")
                    && has("ro") == ro
                    && has("rw") != ro
                    && has("nodev")
                    && !fields
                        .any(|flag| flag.starts_with("shared:") || flag.starts_with("master:")),
                "wrong filesystem, permissions or propagation at {name}"
            );
            seen[i] = true;
        } else {
            ensure!(
                !roles
                    .iter()
                    .any(|&(target, _)| Path::new(path).starts_with(target)),
                "unexpected child mount at {path}"
            );
        }
    }
    ensure!(outer && seen == [true; 3], "missing approved Pod mounts");
    let [work, input, output] = [owned_dir(WORK)?, owned_dir(INPUT)?, owned_dir(OUTPUT)?];
    ensure!(
        work.dev() != input.dev()
            && work.dev() != output.dev()
            && input.dev() != output.dev()
            && statvfs(INPUT)?.f_flag.contains(StatVfsMountFlags::RDONLY) == input_ro,
        "actual Pod scratch mounts are not distinct or input mode differs"
    );
    Ok(())
}

fn mount_root() -> Result<()> {
    let root = Path::new(ROOT);
    for dir in ["proc", "dev", "dev/pts", "dev/shm", "run"] {
        fs::create_dir(root.join(dir))?;
    }
    mount("proc", PROC, "proc", PRIVATE_FS | MountFlags::RDONLY, None)?;
    ensure!(
        status_value(&fs::read_to_string(PROC_STATUS)?, "Pid")? == "1",
        "buildroot proc does not expose the private PID namespace"
    );
    let dev = root.join("dev");
    for (name, expected_major, expected_minor) in
        isolation::DEVICES.into_iter().chain([("full", 1, 7)])
    {
        let source = Path::new("/dev").join(name);
        let dest = dev.join(name);
        File::create_new(&dest)?;
        mount_bind(&source, &dest)?;
        let node = fs::symlink_metadata(&dest)?;
        ensure!(
            node.file_type().is_char_device()
                && major(node.rdev()) == expected_major
                && minor(node.rdev()) == expected_minor,
            "unexpected device at {name}"
        );
    }
    mount(
        "devpts",
        dev.join("pts"),
        "devpts",
        MountFlags::NOSUID | MountFlags::NOEXEC,
        Some(c"newinstance,ptmxmode=0666,mode=0620"),
    )?;
    ensure!(
        fs::metadata(dev.join("pts"))?.dev() != fs::metadata("/dev/pts")?.dev(),
        "buildroot devpts is not private"
    );
    mount(
        "tmpfs",
        dev.join("shm"),
        "tmpfs",
        PRIVATE_FS,
        Some(c"size=16M,mode=1777"),
    )?;
    symlink("pts/ptmx", dev.join("ptmx"))?;
    symlink("/proc/self/fd", dev.join("fd"))?;
    for (name, target) in [("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")] {
        symlink(target, dev.join(name))?;
    }
    isolation::require_fresh_root(root)
}

fn child_status(command: &mut Command) -> Result<String> {
    let output = command.env_clear().arg(PROC_STATUS).output()?;
    ensure!(
        output.status.success(),
        "Pod status probe exited with {}",
        output.status
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn check_file_capability() -> Result<()> {
    fs::create_dir(PROBE_DIR)?;
    fs::set_permissions(PROBE_DIR, fs::Permissions::from_mode(0o755))?;
    {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(PROBE_TOOL)?;
        io::copy(&mut File::open(STATUS_TOOL)?, &mut file)?;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
        let mut observed = [0; 24];
        fsetxattr(&file, c"security.capability", &FILE_CAP, XattrFlags::CREATE)
            .context("write benign file capability on the actual build root")?;
        let read = fgetxattr(&file, c"security.capability", &mut observed)?;
        ensure!(
            observed[..read] == FILE_CAP,
            "work root did not preserve file capability"
        );
    }
    let mut command = Command::new(env::current_exe()?);
    command.arg(PROBE_ARG);
    let status = child_status(&mut command)?;
    let identity_matches = |value: &str, id| {
        let mut fields = value.split_ascii_whitespace();
        (0..4).all(|_| fields.next().and_then(|n| n.parse::<u32>().ok()) == Some(id))
            && fields.next().is_none()
    };
    ensure!(
        identity_matches(status_value(&status, "Uid")?, BUILD_UID)
            && identity_matches(status_value(&status, "Gid")?, BUILD_GID)
            && status_value(&status, "Groups")?.is_empty()
            && status_value(&status, "NoNewPrivs")? == "1"
            && status_value(&status, "Seccomp")? == "2",
        "file capability probe did not run as an isolated build user"
    );
    for name in ["CapPrm", "CapEff"] {
        ensure!(
            status_caps(&status, name)? == 1,
            "file capability probe did not retain only CAP_CHOWN in {name}"
        );
    }
    for name in ["CapInh", "CapAmb"] {
        ensure!(
            status_caps(&status, name)? == 0,
            "file capability probe acquired {name}"
        );
    }
    fs::remove_file(PROBE_TOOL)?;
    fs::remove_dir(PROBE_DIR)?;
    Ok(())
}

pub(super) fn exec_capability_probe(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<()> {
    let status = fs::read_to_string(PROC_STATUS)?;
    ensure!(
        args.next().as_deref() == Some(PROC_STATUS.as_ref())
            && args.next().is_none()
            && status_value(&status, "Pid")? != "1"
            && status_value(&status, "NoNewPrivs")? == "1"
            && status_value(&status, "Seccomp")? == "2",
        "invalid Pod capability probe entry"
    );
    // Use a fresh process, not a post-fork hook: cap_set_ids changes the
    // calling thread's IDs and clears effective capabilities.
    capctl::cap_set_ids(Some(BUILD_UID), Some(BUILD_GID), Some(&[]))?;
    CapState {
        effective: CapSet::empty(),
        permitted: [Cap::CHOWN].into_iter().collect(),
        inheritable: CapSet::empty(),
    }
    .set_current()?;
    // The file activates only a capability this non-root probe already has in
    // permitted. NNP prevents any expansion past that set.
    Err(Command::new(PROBE_TOOL).env_clear().arg(PROC_STATUS).exec())
        .context("execute trusted Pod status probe")
}

fn drop_setup_capabilities(arch_install: bool) -> Result<()> {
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
    let initial = CapState::get_current()?;
    ensure!(
        initial.effective & tools == tools,
        "required build tool capabilities are missing"
    );
    ambient::clear()?;
    CapState {
        effective: tools,
        permitted: tools,
        inheritable: CapSet::empty(),
    }
    .set_current()?;
    // OCI does not grant SETPCAP; do not attempt to change the bounding set.
    // With inherited NNP, exec cannot restore capabilities removed above.
    let status = child_status(&mut Command::new(STATUS_TOOL))?;
    for name in ["CapPrm", "CapEff"] {
        ensure!(
            status_caps(&status, name)? == TOOL_CAPS | if arch_install { 1 << 31 } else { 0 },
            "build tool exec has wrong {name}"
        );
    }
    Ok(())
}

fn unified_cgroup(mounts: &str) -> Result<Option<String>> {
    let memberships = fs::read_to_string("/proc/self/cgroup")?;
    let Some(group) = memberships
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
    else {
        // Dedicated Kata can use cgroup v1 (in particular its devices controller).
        return Ok(None);
    };
    for row in mounts.lines() {
        let Some((mount, fs)) = row.split_once(" - ") else {
            continue;
        };
        if !fs.starts_with("cgroup2 ") {
            continue;
        }
        let mut fields = mount.split_ascii_whitespace().skip(3);
        let root = fields.next().context("missing cgroup mount root")?;
        let target = fields.next().context("missing cgroup target")?;
        let options = fields.next().context("missing cgroup options")?;
        if target != isolation::CGROUP {
            continue;
        }
        ensure!(
            options.split(',').any(|flag| flag == "ro"),
            "writable Pod cgroup mount"
        );
        let suffix = Path::new(group).strip_prefix(root)?;
        ensure!(
            suffix
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
            "non-canonical Pod cgroup membership"
        );
        let mut path = PathBuf::from(target);
        path.push(suffix);
        ensure!(
            path.join("cgroup.procs").is_file(),
            "Pod cgroup is not visible"
        );
        return Ok(Some(
            path.to_str().context("invalid Pod cgroup path")?.to_owned(),
        ));
    }
    Ok(None)
}

fn check_cgroup(cgroup: &str, budget: Budget) -> Result<()> {
    let cgroup = Path::new(cgroup);
    let cpu = fs::read_to_string(cgroup.join("cpu.max"))?;
    let mut parts = cpu.split_whitespace();
    let quota: u64 = parts.next().context("missing Pod CPU quota")?.parse()?;
    let period: u64 = parts.next().context("missing Pod CPU period")?.parse()?;
    let memory: u64 = fs::read_to_string(cgroup.join("memory.max"))?
        .trim()
        .parse()?;
    ensure!(
        period > 0
            && u128::from(quota) * 1000 == u128::from(period) * u128::from(budget.cpu_limit_millis)
            && memory == budget.memory_bytes,
        "Pod cgroup ceilings do not match Start"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_pod_profile_is_rejected_as_preflight() {
        let profile = TrustedProfile {
            id: "native-pod".into(),
            bootstrap_id: "pod-bootstrap".into(),
            bootstrap_sha256: [1; 32],
            isolation: IsolationClass::Container,
            architecture: "x86_64".into(),
        };
        let error = run_pod(PodRuntime::Kata, 1 << 30, &profile).unwrap_err();
        assert!(error.is::<PodPreflightError>(), "{error:#}");
    }
}
