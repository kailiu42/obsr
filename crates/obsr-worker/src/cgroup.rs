//! Delegated cgroup v2 hierarchy for worker-owned build processes.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::mount::{MountPropagationFlags, mount_bind, mount_change};
use tokio::process::Command;
use tokio::time::{self, Instant};

use crate::executor::{VmType, clear_root};

const SUPERVISOR: &str = "obsr-supervisor";
const JOBS: &str = "obsr-jobs";
const CPU_PERIOD_US: u64 = 1_000_000;
const EMPTY_POLL: Duration = Duration::from_millis(50);

// Keep paths and obs-build arguments separate from shell source. The namespaced
// shell moves off the slot root before enabling controllers for its children.
const ENTER: &str = r#"
printf '%s\n' "$$" > "$1/cgroup.procs" || exit 3
shift
exec "$@"
"#;
const ENTER_PODMAN: &str = r#"
mount -t cgroup2 -o nosuid,nodev,noexec none /sys/fs/cgroup || exit 3
printf '%s\n' "$$" > /sys/fs/cgroup/tool/cgroup.procs || exit 3
printf '%s\n' '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control || exit 3
touch -- .podman-namespaces-ready || exit 3
exec "$@"
"#;
const CGROUP_NS: &str = ".podman-cgroup-ns";
const MOUNT_NS: &str = ".podman-mount-ns";
const NS_READY: &str = ".podman-namespaces-ready";

/// Worker-owned subtree. The worker itself is kept in a separate leaf.
#[derive(Debug)]
pub(crate) struct Cgroups {
    jobs: PathBuf,
    vm: VmType,
    memory: bool,
}

/// An attempt's cgroup stays present until the supervisor has sampled its final counters.
#[derive(Debug)]
pub(crate) struct JobCgroup {
    path: PathBuf,
    vm: VmType,
    cpu_quota: Option<u64>,
    memory_bytes: Option<u64>,
}

impl Cgroups {
    /// Prepare the subtree before accepting work. A populated delegation shared
    /// with unrelated processes is not usable (the kernel rejects enabling controllers).
    pub(crate) async fn setup(vm: VmType, build_root: &Path) -> Result<Self> {
        let groups = Self::setup_at(vm, &current_path()?, false)
            .context("setting up cgroup v2 for the worker (systemd service needs Delegate=yes)")?;
        if vm == VmType::Podman {
            let probe =
                tempfile::tempdir_in(build_root).context("creating namespace probe root")?;
            let result = probe_podman_namespace(probe.path()).await;
            clear_root(probe.path())
                .await
                .context("cleaning up the Podman namespace probe")?;
            result?;
        }
        Ok(groups)
    }

    pub(crate) fn setup_yocto(vm: VmType) -> Result<Self> {
        Self::setup_at(vm, &current_path()?, true)
            .context("setting up the delegated cgroup v2 subtree for Yocto")
    }

    fn setup_at(vm: VmType, current: &Path, yocto: bool) -> Result<Self> {
        let root = if current.file_name() == Some(OsStr::new(SUPERVISOR)) {
            current.parent().context("no worker cgroup parent")?
        } else {
            current
        };
        // The host hierarchy root has no cgroup.type; a private namespace's
        // root can be a valid non-root cgroup in the underlying hierarchy.
        ensure!(
            read_control(root, "cgroup.type")?.trim() == "domain",
            "worker needs a delegated domain cgroup"
        );
        let controllers = read_control(root, "cgroup.controllers")?;
        let needed: &[&str] = match vm {
            VmType::Kvm if yocto => &["cpu", "memory", "pids"],
            VmType::Kvm => &["cpu"],
            VmType::Podman => &["cpu", "memory", "pids"],
            VmType::Kube => anyhow::bail!("Kubernetes jobs do not use host cgroup setup"),
        };
        for controller in needed {
            ensure!(
                controllers
                    .split_whitespace()
                    .any(|name| name == *controller),
                "missing {controller} controller in {}",
                root.display()
            );
        }
        let supervisor = root.join(SUPERVISOR);
        mkdir(&supervisor)?;
        if current != supervisor {
            write_control(&supervisor, "cgroup.procs", std::process::id().to_string())?;
        }
        let memory = controllers.split_whitespace().any(|name| name == "memory");
        let enable = match vm {
            VmType::Kvm if yocto => "+cpu +memory +pids",
            VmType::Kvm if memory => "+cpu +memory",
            VmType::Kvm => "+cpu",
            VmType::Podman => "+cpu +memory +pids",
            VmType::Kube => unreachable!("Kubernetes does not use host cgroup setup"),
        };
        write_control(root, "cgroup.subtree_control", enable)?;
        let jobs = root.join(JOBS);
        mkdir(&jobs)?;
        write_control(&jobs, "cgroup.subtree_control", enable)?;
        OpenOptions::new()
            .write(true)
            .open(jobs.join("cgroup.kill"))
            .context("checking cgroup.kill is available")?;

        Ok(Self { jobs, vm, memory })
    }

    pub(crate) fn has_memory(&self) -> bool {
        self.memory
    }

    /// Create a fresh slot. Neither an old cgroup nor a failed limit is reusable.
    pub(crate) fn create(
        &self,
        slot: u32,
        cpu_millis: Option<u64>,
        memory_bytes: Option<u64>,
    ) -> Result<JobCgroup> {
        let cpu_quota = cpu_millis
            .map(|cpu| {
                cpu.checked_mul(CPU_PERIOD_US / 1000)
                    .context("CPU quota exceeds the cgroup limit range")
            })
            .transpose()?;
        let path = self.jobs.join(slot.to_string());
        fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        let configure = || -> Result<()> {
            if self.vm == VmType::Kvm
                && let Some(quota) = cpu_quota
            {
                write_control(&path, "cpu.max", format!("{quota} {CPU_PERIOD_US}"))?;
            }
            if self.vm == VmType::Kvm
                && let Some(bytes) = memory_bytes
            {
                write_control(&path, "memory.max", bytes.to_string())?;
                write_control(&path, "memory.swap.max", "0")?;
            }
            if self.vm == VmType::Podman {
                fs::create_dir(path.join("tool")).context("creating Podman's tool cgroup")?;
            }
            Ok(())
        };
        if let Err(error) = configure() {
            if let Err(cleanup) = remove_tree(&path) {
                tracing::warn!(%cleanup, "could not remove unconfigured build cgroup");
            }
            return Err(error);
        }
        Ok(JobCgroup {
            path,
            vm: self.vm,
            cpu_quota,
            memory_bytes,
        })
    }

    pub(crate) fn create_yocto(
        &self,
        slot: u32,
        cpu_millis: u64,
        memory_bytes: u64,
    ) -> Result<JobCgroup> {
        let group = self.create(slot, Some(cpu_millis), Some(memory_bytes))?;
        if self.vm == VmType::Kvm {
            return Ok(group);
        }
        let limit = || -> Result<()> {
            let quota = group.cpu_quota.context("missing Yocto CPU quota")?;
            write_control(&group.path, "cpu.max", format!("{quota} {CPU_PERIOD_US}"))?;
            write_control(&group.path, "memory.max", memory_bytes.to_string())?;
            write_control(&group.path, "memory.swap.max", "0")?;
            write_control(&group.path, "cgroup.subtree_control", "+cpu +memory +pids")?;
            Ok(())
        };
        if let Err(error) = limit() {
            remove_tree(&group.path).context("removing unconfigured Yocto cgroup")?;
            return Err(error);
        }
        Ok(group)
    }

    /// Locate a previous attempt, without assuming its original quota.
    pub(crate) fn job(&self, slot: u32) -> Result<Option<JobCgroup>> {
        let path = self.jobs.join(slot.to_string());
        match fs::metadata(&path) {
            Ok(_) => Ok(Some(JobCgroup {
                path,
                vm: self.vm,
                cpu_quota: None,
                memory_bytes: None,
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
        }
    }

    /// Enumerate stale slots even if the configured concurrency has since shrunk.
    pub(crate) fn slots(&self) -> Result<Vec<u32>> {
        let mut slots = Vec::new();
        for entry in fs::read_dir(&self.jobs)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let name = entry.file_name();
                let text = name.to_str().context("non-UTF-8 slot cgroup name")?;
                let slot: u32 = text.parse().context("invalid slot cgroup name")?;
                ensure!(
                    slot.to_string() == text,
                    "non-canonical slot cgroup name {text}"
                );
                slots.push(slot);
            }
        }
        Ok(slots)
    }

    /// Remove a stale slot after attempting the executor's backend-specific cleanup.
    pub(crate) async fn cleanup(&self, slot: u32, grace: Duration) -> Result<()> {
        if let Some(job) = self.job(slot)? {
            job.cleanup(grace).await?;
        }
        Ok(())
    }
}

impl JobCgroup {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// An OOM kill independently observed by the host in this slot.
    pub(crate) fn oom_kills(&self) -> Option<u32> {
        let events = fs::read_to_string(self.path.join("memory.events.local")).ok()?;
        events
            .lines()
            .find_map(|line| line.strip_prefix("oom_kill ")?.parse().ok())
    }

    /// Build the argv prefix. Launch has the only write access to its namespace
    /// handles; they live beside the trusted obs-build arguments, not in `.mount`.
    pub(crate) fn launcher(&self, root: &Path) -> Result<Vec<OsString>> {
        let mut argv: Vec<OsString> = ["/bin/sh", "-c", ENTER, "obsr-cgroup"]
            .into_iter()
            .map(OsString::from)
            .collect();
        argv.push(self.path.as_os_str().to_owned());
        if self.vm == VmType::Podman {
            // The extra success marker is created only after both namespace
            // handles were bound and the tool was placed below the slot.
            argv.extend(podman_unshare(root)?);
            argv.extend(
                ["--", "/bin/sh", "-c", ENTER_PODMAN, "obsr-podman"]
                    .into_iter()
                    .map(OsString::from),
            );
        }
        Ok(argv)
    }

    /// Run a control command in the build's namespaces, if the build got that far.
    pub(crate) fn namespace_prefix(&self, root: &Path) -> Option<Vec<OsString>> {
        if self.vm != VmType::Podman || !self.launch_ready(root) {
            return None;
        }
        Some(vec![
            "/usr/bin/nsenter".into(),
            namespace_arg("--cgroup=", &root.join(CGROUP_NS)),
            namespace_arg("--mount=", &root.join(MOUNT_NS)),
            "--".into(),
        ])
    }

    pub(crate) fn launch_ready(&self, root: &Path) -> bool {
        self.vm != VmType::Podman || root.join(NS_READY).is_file()
    }

    /// Keep this handle alive for the command's lifetime. Only fields relevant
    /// to cgroup enforcement override the worker's existing containers.conf.
    pub(crate) fn podman_config(&self, root: &Path) -> Result<Option<tempfile::NamedTempFile>> {
        if self.vm != VmType::Podman {
            return Ok(None);
        }
        let mut file =
            tempfile::NamedTempFile::new_in(root).context("creating Podman config override")?;
        writeln!(file, "[engine]\ncgroup_manager = \"cgroupfs\"")?;
        if self.cpu_quota.is_some() || self.memory_bytes.is_some() {
            write!(file, "[containers]\ncgroup_conf = [")?;
            if let Some(quota) = self.cpu_quota {
                write!(file, "\"cpu.max={quota} {CPU_PERIOD_US}\", ")?;
            }
            if let Some(bytes) = self.memory_bytes {
                write!(file, "\"memory.max={bytes}\", \"memory.swap.max=0\", ")?;
            }
            writeln!(file, "]")?;
        }
        Ok(Some(file))
    }

    pub(crate) fn populated(&self) -> Result<bool> {
        let events = read_control(&self.path, "cgroup.events")?;
        match events
            .lines()
            .find_map(|line| line.strip_prefix("populated "))
        {
            Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => anyhow::bail!("missing populated state for {}", self.path.display()),
        }
    }

    /// Allow backend teardown first, then kill and reap any escaped descendants.
    pub(crate) async fn cleanup(&self, grace: Duration) -> Result<()> {
        self.reap(grace).await?;
        remove_tree(&self.path)
    }

    /// Empty without deleting the cgroup, so backend cleanup can retry in its namespace.
    pub(crate) async fn reap(&self, grace: Duration) -> Result<()> {
        if !self.wait_empty(grace).await? {
            write_control(&self.path, "cgroup.kill", "1")?;
            ensure!(
                self.wait_empty(grace).await?,
                "processes remain in {} after cgroup.kill",
                self.path.display()
            );
        }
        Ok(())
    }

    async fn wait_empty(&self, grace: Duration) -> Result<bool> {
        let end = Instant::now() + grace;
        while self.populated()? {
            if Instant::now() >= end {
                return Ok(false);
            }
            time::sleep_until((Instant::now() + EMPTY_POLL).min(end)).await;
        }
        Ok(true)
    }
}

fn podman_unshare(root: &Path) -> Result<[OsString; 3]> {
    // The kernel rejects binding a mount namespace handle below a shared
    // mount. Keep the worker and its parent mounts unchanged.
    mount_bind(root, root).context("binding the Podman slot root")?;
    mount_change(root, MountPropagationFlags::PRIVATE)
        .context("making the Podman slot root private")?;
    for name in [CGROUP_NS, MOUNT_NS] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(name))?;
    }
    Ok([
        "/usr/bin/unshare".into(),
        namespace_arg("--cgroup=", &root.join(CGROUP_NS)),
        namespace_arg("--mount=", &root.join(MOUNT_NS)),
    ])
}

async fn probe_podman_namespace(root: &Path) -> Result<()> {
    let [program, cgroup, mount] = podman_unshare(root)?;
    let output = Command::new(program)
        .args([cgroup, mount])
        .args([
            "--",
            "/bin/sh",
            "-c",
            "mount -t cgroup2 none /sys/fs/cgroup",
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .context("probing persistent Podman namespaces")?;
    ensure!(
        output.status.success(),
        "cannot mount and persist the Podman namespaces: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn namespace_arg(option: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(option);
    arg.push(path);
    arg
}

fn mkdir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(error) => Err(error).with_context(|| format!("creating {}", path.display())),
    }
}

fn remove_tree(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_tree(&entry.path())?;
        }
    }
    fs::remove_dir(path).with_context(|| format!("removing {}", path.display()))
}

fn read_control(path: &Path, name: &str) -> Result<String> {
    let control = path.join(name);
    fs::read_to_string(&control).with_context(|| format!("reading {}", control.display()))
}

fn write_control(path: &Path, name: &str, value: impl AsRef<[u8]>) -> Result<()> {
    let control = path.join(name);
    OpenOptions::new()
        .write(true)
        .open(&control)
        .and_then(|mut file| file.write_all(value.as_ref()))
        .with_context(|| format!("writing {}", control.display()))
}

/// Resolve the worker's current unified cgroup within the visible mount.
pub(crate) fn current_path() -> Result<PathBuf> {
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let current = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("no unified cgroup v2 membership")?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mounts.lines() {
        let Some((fields, runtime)) = line.split_once(" - ") else {
            continue;
        };
        if !runtime.starts_with("cgroup2 ") {
            continue;
        }
        let mut fields = fields.split_ascii_whitespace().skip(3);
        let (Some(root), Some(mount)) = (fields.next(), fields.next()) else {
            continue;
        };
        let root = mount_path(root);
        if let Ok(suffix) = Path::new(current).strip_prefix(root) {
            let mut path = mount_path(mount);
            if !suffix.as_os_str().is_empty() {
                path.push(suffix);
            }
            if path.join("cgroup.procs").is_file() {
                return Ok(path);
            }
        }
    }
    anyhow::bail!("no cgroup2 mount contains {current}")
}

fn mount_path(field: &str) -> PathBuf {
    if !field.contains('\\') {
        return PathBuf::from(field);
    }
    let mut decoded = Vec::with_capacity(field.len());
    let mut rest = field.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        match rest {
            b if b.starts_with(br"\040") => decoded.push(b' '),
            b if b.starts_with(br"\011") => decoded.push(b'\t'),
            b if b.starts_with(br"\012") => decoded.push(b'\n'),
            b if b.starts_with(br"\134") => decoded.push(b'\\'),
            _ => {
                decoded.push(first);
                rest = tail;
                continue;
            }
        }
        rest = &rest[4..];
    }
    PathBuf::from(OsString::from_vec(decoded))
}
