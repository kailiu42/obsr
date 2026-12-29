// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    env,
    ffi::OsString,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::OwnedFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt as _,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use obsr_builder::{
    kvm::{
        BootPlan, DEFAULT_FALLBACK_INITRD_PATH, DEFAULT_FALLBACK_KERNEL_PATH, DEFAULT_RUNNER_PATH,
    },
    local::{
        self, ContainerConnection, ContainerLaunch, ContainerLauncher, LocalBudget,
        LocalCancellation, LocalProfile, PtyInput, PtyIo, ReapError,
    },
};
use rustix::{
    fs::{Mode, OFlags, ioctl_ficlone, open, statvfs},
    io::Errno,
    process::{Pid, Signal, geteuid, getpgrp, kill_process_group},
    termios::{OptionalActions, Termios, tcgetattr, tcgetpgrp, tcgetwinsize, tcsetattr},
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::BackendChoice;
use crate::context::Context as CliContext;

#[cfg(test)]
mod tests;

const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const ID_MAP: &str = "0:0:65536";
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct ProfileMismatch(&'static str);

impl fmt::Display for ProfileMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ProfileMismatch {}

#[derive(Debug)]
pub(super) enum Runtime {
    Kvm(Kvm),
    Podman(Podman),
}

impl Runtime {
    pub(super) async fn load(
        context: &CliContext,
        backend: BackendChoice,
        arch: &str,
        expected: Option<(String, &'static str)>,
    ) -> Result<Self> {
        Self::load_for_profile(context, backend, arch, expected, false).await
    }

    /// Reenter a registered root whose profile may predate four-format bootstrap.
    pub(super) async fn load_registered(
        context: &CliContext,
        backend: BackendChoice,
        arch: &str,
        expected_profile: String,
        mismatch: &'static str,
    ) -> Result<Self> {
        Self::load_for_profile(
            context,
            backend,
            arch,
            Some((expected_profile, mismatch)),
            true,
        )
        .await
    }

    async fn load_for_profile(
        context: &CliContext,
        backend: BackendChoice,
        arch: &str,
        expected: Option<(String, &'static str)>,
        allow_legacy_bootstrap: bool,
    ) -> Result<Self> {
        let host_arch = super::host_arch();
        ensure!(
            arch == host_arch,
            "the native local builder requires the host architecture {host_arch} (requested {arch})"
        );
        match backend {
            BackendChoice::Kvm => {
                context
                    .with_local_interrupt(async |interrupt| {
                        super::run_local_with_interrupt(
                            move |cancel| {
                                let kvm = Kvm::load_for_profile(
                                    |name| env::var_os(name),
                                    host_arch,
                                    expected
                                        .as_ref()
                                        .map(|(id, message)| (id.as_str(), *message)),
                                    cancel,
                                )?;
                                kvm.probe(cancel)?;
                                Ok(Self::Kvm(kvm))
                            },
                            async {
                                let _ = interrupt.await;
                            },
                        )
                        .await
                    })
                    .await
            }
            BackendChoice::Podman => {
                let legacy_profile = if allow_legacy_bootstrap {
                    expected.as_ref().map(|(id, _)| id.as_str())
                } else {
                    None
                };
                let podman = Podman::load(arch, legacy_profile)?;
                if let Some((id, message)) = expected {
                    ensure!(podman.id == id, ProfileMismatch(message));
                }
                Ok(Self::Podman(podman))
            }
        }
    }

    pub(super) fn is_kvm(&self) -> bool {
        matches!(self, Self::Kvm(_))
    }

    pub(super) fn profile_id(&self) -> &str {
        match self {
            Self::Kvm(kvm) => &kvm.id,
            Self::Podman(podman) => &podman.id,
        }
    }

    pub(super) fn profile(&self) -> LocalProfile {
        match self {
            Self::Kvm(kvm) => LocalProfile::kvm(&kvm.bundle),
            Self::Podman(podman) => podman.profile.clone(),
        }
    }

    pub(super) fn budget(&self) -> LocalBudget {
        let (memory_bytes, disk_bytes, root_bytes) = match self {
            Self::Kvm(_) => (3 * GIB + 128 * MIB, 4 * GIB, 4 * GIB + 256 * MIB),
            Self::Podman(podman) => (3 * GIB, podman.capacity, podman.capacity),
        };
        LocalBudget {
            cpu_millis: 2_000,
            memory_bytes,
            disk_bytes,
            root_bytes,
            jobs: 2,
            wall_timeout: Duration::from_secs(3600),
            handshake_timeout: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(30),
            log_idle_timeout: Duration::from_secs(180),
            max_log_bytes: 64 * MIB,
            max_output_bytes: GIB,
            max_output_files: 256,
        }
    }

    pub(super) fn backend(&mut self) -> local::Backend<'_> {
        match self {
            Self::Kvm(kvm) => local::Backend::Kvm(&kvm.bundle),
            Self::Podman(podman) => local::Backend::Container(podman),
        }
    }

    pub(super) fn check_root_location(&self, path: &Path) -> Result<()> {
        match self {
            Self::Kvm(_) => Ok(()),
            Self::Podman(podman) => match path.symlink_metadata() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    podman.check_directory(path.parent().context("missing build root parent")?)
                }
                Err(error) => Err(error.into()),
                Ok(_) => podman.check_directory(path),
            },
        }
    }

    /// Reflink into a new pathname below the caller's private, locked registry.
    pub(super) fn copy_root(&self, from: &Path, to: &Path) -> Result<()> {
        let copy = match self {
            Self::Kvm(_) => {
                let source = File::from(open(
                    from,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )?);
                ensure!(
                    source.metadata()?.is_file(),
                    "snapshot source is not a file"
                );
                let target = OpenOptions::new().write(true).create_new(true).open(to)?;
                ioctl_ficlone(&target, &source).map_err(anyhow::Error::from)
            }
            Self::Podman(podman) => {
                podman.check_directory(from)?;
                podman.check_directory(to.parent().context("missing destination parent")?)?;
                fs::create_dir(to)?;
                checked(
                    podman
                        .unshare()
                        .args([
                            "cp",
                            "-aT",
                            "--preserve=xattr",
                            "--one-file-system",
                            "--reflink=always",
                            "--",
                        ])
                        .arg(from)
                        .arg(to),
                    "reflink mapped Podman root",
                )
            }
        };
        if let Err(error) = copy {
            self.remove_root(to)
                .with_context(|| format!("remove incomplete reflink after {error:#}"))?;
            return Err(error)
                .with_context(|| format!("cannot reflink {} to {}", from.display(), to.display()));
        }
        Ok(())
    }

    pub(super) fn remove_root(&self, path: &Path) -> Result<()> {
        match self {
            Self::Kvm(_) => match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
            },
            Self::Podman(podman) => {
                podman.check_directory(path.parent().context("missing root parent")?)?;
                checked(
                    podman
                        .unshare()
                        .args(["rm", "-rf", "--one-file-system", "--"])
                        .arg(path),
                    "remove mapped Podman root",
                )
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct Kvm {
    bundle: BootPlan,
    id: String,
}

impl Kvm {
    fn load_fixed(
        runner: Option<&Path>,
        fallback: Option<(&Path, &Path)>,
        arch: &str,
    ) -> Result<Self> {
        let bundle = BootPlan::load(runner, fallback).map_err(|error| {
            let runner_source = if runner.is_some() {
                format!("explicit {KVM_RUNNER}")
            } else {
                format!("default {DEFAULT_RUNNER_PATH}")
            };
            let fallback_source = if fallback.is_some() {
                format!("explicit {KVM_KERNEL} and {KVM_INITRD}")
            } else {
                format!(
                    "dedicated {DEFAULT_FALLBACK_KERNEL_PATH} + {DEFAULT_FALLBACK_INITRD_PATH}; \
                     generic host kernels are not auto-discovered. To use one, set {KVM_KERNEL} \
                     and {KVM_INITRD} together (host initrds can contain secrets)"
                )
            };
            let diagnostic = format!(
                "local KVM boot materials are invalid (runner: {runner_source}; \
                 fallback: {fallback_source}). Invalid explicit paths never fall back to \
                 automatic discovery: {error:#}"
            );
            error.context(diagnostic)
        })?;
        let identity = bundle.identity();
        ensure!(
            identity.architecture == arch,
            "host-managed KVM boot materials do not match architecture {arch}"
        );
        let id = format!("kvm:{}", hex::encode(identity.composition_sha256));
        Ok(Self { bundle, id })
    }

    fn load_for_profile(
        lookup: impl Fn(&str) -> Option<OsString>,
        arch: &str,
        expected: Option<(&str, &'static str)>,
        cancel: &LocalCancellation,
    ) -> Result<Self> {
        ensure!(
            cancel.as_driver().reason().is_none(),
            "local operation canceled"
        );
        let paths = KvmBootSelection::from_lookup(lookup)?;
        let fallback = paths
            .fallback
            .as_ref()
            .map(|(kernel, initrd)| (kernel.as_path(), initrd.as_path()));
        let loaded = Self::load_fixed(paths.runner.as_deref(), fallback, arch);
        ensure!(
            cancel.as_driver().reason().is_none(),
            "local operation canceled"
        );
        let kvm = loaded?;
        if let Some((id, message)) = expected {
            ensure!(kvm.id == id, ProfileMismatch(message));
        }
        Ok(kvm)
    }

    fn probe(&self, cancel: &LocalCancellation) -> Result<()> {
        self.bundle
            .probe_with_cancellation(cancel.as_driver())
            .map_err(|error| {
                let diagnostic = format!("local KVM startup probe failed: {error:#}");
                error.context(diagnostic)
            })
    }
}

#[derive(Debug)]
pub(super) struct Podman {
    roots: PathBuf,
    capacity: u64,
    tooling: Arc<TempDir>,
    image: String,
    profile: LocalProfile,
    id: String,
}

impl Podman {
    fn load(arch: &str, legacy_profile: Option<&str>) -> Result<Self> {
        ensure!(
            !geteuid().is_root(),
            "local Podman builds must run rootless"
        );
        let oci_arch = match arch {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => bail!("unsupported native Podman architecture {arch}"),
        };
        let roots = required_path("OBSR_LOCAL_PODMAN_ROOTS")?.canonicalize()?;
        let parent = roots.parent().context("Podman root store cannot be /")?;
        ensure!(
            roots.is_dir() && fs::metadata(&roots)?.dev() != fs::metadata(parent)?.dev(),
            "OBSR_LOCAL_PODMAN_ROOTS must be a dedicated, size-capped filesystem mount"
        );
        let capacity = filesystem_bytes(&roots)?;
        ensure!(
            capacity >= GIB,
            "Podman root filesystem needs at least 1 GiB"
        );
        let image = env::var("OBSR_LOCAL_PODMAN_IMAGE")
            .context("set OBSR_LOCAL_PODMAN_IMAGE to a preloaded registry image digest")?;
        let image_digest = image_digest(&image)?;

        let tooling = tempfile::tempdir_in(&roots).context("stage private Podman tooling")?;
        let expected_runner = required_digest("OBSR_LOCAL_PODMAN_RUNNER_SHA256")?;
        let runner = match env::var_os("OBSR_BUILDER_RUNNER") {
            Some(path) => PathBuf::from(path),
            None => env::current_exe()?.with_file_name("obsr-builder-runner"),
        };
        stage_runner(&runner, &tooling.path().join("runner"), expected_runner)?;
        fs::write(
            tooling.path().join("containers.conf"),
            "[containers]\nvolumes = []\ndevices = []\nenv = []\nenv_host = false\n",
        )?;

        let inspect = capture(
            podman_command(tooling.path(), Some("15s"))
                .args(["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}"])
                .arg(&image),
            "inspect the preloaded Podman image",
        )?;
        ensure!(
            std::str::from_utf8(&inspect.stdout)?.trim() == format!("linux/{oci_arch}"),
            "pinned Podman image does not match linux/{oci_arch}"
        );
        let maps = capture(
            podman_command(tooling.path(), Some("15s")).args([
                "unshare",
                "cat",
                "/proc/self/uid_map",
                "/proc/self/gid_map",
            ]),
            "read effective Podman UID and GID maps",
        )?;
        const BOOTSTRAP: &str = "obsr-oci-v2";
        let fingerprint = |bootstrap: Option<&str>| -> [u8; 32] {
            let mut hash = Sha256::new();
            hash.update(b"obsr-osc-podman-v1\0");
            hash.update(image_digest);
            hash.update(expected_runner);
            hash.update(arch.as_bytes());
            hash.update([0]);
            hash.update(ID_MAP.as_bytes());
            hash.update([0]);
            hash.update(&maps.stdout);
            if let Some(bootstrap) = bootstrap {
                hash.update([0]);
                hash.update(bootstrap.as_bytes());
            }
            hash.finalize().into()
        };
        let profile_id = |fingerprint| format!("podman:{}", hex::encode(fingerprint));
        let current = fingerprint(Some(BOOTSTRAP));
        let current_id = profile_id(current);
        let (id, bootstrap, fingerprint) =
            if let Some(expected_profile) = legacy_profile.filter(|id| *id != current_id) {
                let legacy = fingerprint(None);
                let legacy_id = profile_id(legacy);
                if legacy_id == expected_profile {
                    (legacy_id, "obsr-oci-rpm-v1", legacy)
                } else {
                    (current_id, BOOTSTRAP, current)
                }
            } else {
                (current_id, BOOTSTRAP, current)
            };
        let profile = LocalProfile::container(
            "obsr-local-podman-v1".into(),
            bootstrap.into(),
            image_digest,
            arch.into(),
            fingerprint,
        );
        Ok(Self {
            roots,
            capacity,
            tooling: Arc::new(tooling),
            image,
            profile,
            id,
        })
    }

    fn check_directory(&self, path: &Path) -> Result<()> {
        let real = path
            .canonicalize()
            .with_context(|| format!("resolve Podman root location {}", path.display()))?;
        ensure!(
            path == real && real.starts_with(&self.roots),
            "Podman root must be inside OBSR_LOCAL_PODMAN_ROOTS ({}) without symlinks",
            self.roots.display()
        );
        let meta = fs::metadata(path)?;
        ensure!(
            meta.is_dir()
                && meta.dev() == fs::metadata(&self.roots)?.dev()
                && filesystem_bytes(path)? == self.capacity,
            "Podman root is not on the configured size-capped filesystem"
        );
        Ok(())
    }

    fn unshare(&self) -> Command {
        let mut command = podman_command(self.tooling.path(), None);
        command.arg("unshare");
        command
    }
}

const KVM_RUNNER: &str = "OBSR_NATIVE_KVM_RUNNER";
const KVM_KERNEL: &str = "OBSR_NATIVE_KVM_FALLBACK_KERNEL";
const KVM_INITRD: &str = "OBSR_NATIVE_KVM_FALLBACK_INITRD";

#[derive(Debug)]
struct KvmBootSelection {
    runner: Option<PathBuf>,
    fallback: Option<(PathBuf, PathBuf)>,
}

impl KvmBootSelection {
    fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        if lookup("OBSR_NATIVE_KVM_BUNDLE").is_some()
            || lookup("OBSR_NATIVE_KVM_PUBLIC_KEY").is_some()
        {
            bail!(
                "OBSR_NATIVE_KVM_BUNDLE and OBSR_NATIVE_KVM_PUBLIC_KEY were removed; use the \
                 host-managed runner (default {DEFAULT_RUNNER_PATH} or {KVM_RUNNER}) and dedicated \
                 {DEFAULT_FALLBACK_KERNEL_PATH} + {DEFAULT_FALLBACK_INITRD_PATH} (or {KVM_KERNEL} \
                 and {KVM_INITRD})"
            );
        }
        let path = |name| {
            let Some(raw) = lookup(name) else {
                return Ok(None);
            };
            let path = PathBuf::from(raw);
            ensure!(path.is_absolute(), "{name} must be an absolute path");
            Ok(Some(path))
        };
        let runner = path(KVM_RUNNER)?;
        let fallback = match (path(KVM_KERNEL)?, path(KVM_INITRD)?) {
            (Some(kernel), Some(initrd)) => Some((kernel, initrd)),
            (None, None) => None,
            _ => bail!("{KVM_KERNEL} and {KVM_INITRD} must be set together or both omitted"),
        };
        Ok(Self { runner, fallback })
    }
}

fn required_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(env::var_os(name).with_context(|| format!("set {name}"))?);
    ensure!(path.is_absolute(), "{name} must be an absolute path");
    Ok(path)
}

fn required_digest(name: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(
        env::var(name).with_context(|| format!("set {name}"))?,
        &mut bytes,
    )
    .with_context(|| format!("expected 64 hex digits in {name}"))?;
    Ok(bytes)
}

fn image_digest(image: &str) -> Result<[u8; 32]> {
    let (repository, digest) = image
        .split_once("@sha256:")
        .context("OBSR_LOCAL_PODMAN_IMAGE must end in @sha256:<digest>")?;
    let (registry, name) = repository
        .split_once('/')
        .context("OBSR_LOCAL_PODMAN_IMAGE must name a registry")?;
    ensure!(
        (registry.contains(['.', ':']) || registry == "localhost")
            && !name.is_empty()
            && !name.contains(['@', ':'])
            && !image.bytes().any(|byte| byte.is_ascii_whitespace())
            && digest.bytes().all(|byte| !byte.is_ascii_uppercase()),
        "OBSR_LOCAL_PODMAN_IMAGE must be a fully qualified digest reference"
    );
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).context("invalid Podman image SHA-256")?;
    Ok(bytes)
}

fn filesystem_bytes(path: &Path) -> Result<u64> {
    let stat = statvfs(path)?;
    stat.f_blocks
        .checked_mul(stat.f_frsize)
        .context("Podman root filesystem capacity overflow")
}

fn stage_runner(source: &Path, target: &Path, expected: [u8; 32]) -> Result<()> {
    ensure!(source.is_absolute(), "OBSR_BUILDER_RUNNER must be absolute");
    let mut source = File::from(
        open(
            source,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("open builder runner {}", source.display()))?,
    );
    ensure!(
        source.metadata()?.is_file(),
        "builder runner must be a file"
    );
    let mut target = File::create_new(target)?;
    let mut digest = Sha256::new();
    let mut buf = [0; 16 * 1024];
    loop {
        let count = source.read(&mut buf)?;
        if count == 0 {
            break;
        }
        let data = &buf[..count];
        digest.update(data);
        target.write_all(data)?;
    }
    let actual: [u8; 32] = digest.finalize().into();
    ensure!(actual == expected, "Podman builder runner SHA-256 mismatch");
    target.set_permissions(fs::Permissions::from_mode(0o500))?;
    Ok(())
}

fn podman_command(tooling: &Path, timeout: Option<&str>) -> Command {
    let mut command = if let Some(timeout) = timeout {
        let mut command = Command::new("timeout");
        command.args(["--kill-after=1s", timeout, "podman"]);
        command
    } else {
        Command::new("podman")
    };
    command
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .env("CONTAINERS_CONF", tooling.join("containers.conf"))
        .current_dir("/")
        .args([
            "--remote=false",
            "--default-mounts-file=/dev/null",
            "--hooks-dir",
        ])
        .arg(tooling)
        .stdin(Stdio::null());
    // Podman needs its rootless storage and systemd runtime, not the caller's
    // proxy settings, remote connection variables or authentication agents.
    for name in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        if let Some(value) = env::var_os(name).filter(|value| Path::new(value).is_absolute()) {
            command.env(name, value);
        }
    }
    command
}

fn checked(command: &mut Command, operation: &str) -> Result<()> {
    let status = command.status().with_context(|| operation.to_owned())?;
    ensure!(status.success(), "{operation}: {status}");
    Ok(())
}

fn capture(command: &mut Command, operation: &str) -> Result<Output> {
    let output = command.output().with_context(|| operation.to_owned())?;
    ensure!(
        output.status.success(),
        "{operation}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output)
}

// Never follow a mountpoint symlink left in a persistent root. Build /dev from
// scratch, using only the container's private devices, before dropping setup
// privileges. The read-only, pinned image supplies the setup tools.
const ROOT_SETUP: &str = r#"umask 022
for dir in /buildroot/proc /buildroot/run /buildroot/dev; do
    test ! -L "$dir"
    mkdir -p -- "$dir"
done
mount -t proc -o ro,nosuid,nodev,noexec proc /buildroot/proc
mount -t tmpfs -o size=1m,mode=0755,nosuid,nodev,noexec tmpfs /buildroot/dev
mkdir /buildroot/dev/pts /buildroot/dev/shm
for device in null zero random urandom tty; do
    dest=/buildroot/dev/$device
    : > "$dest"
    mount --bind "/dev/$device" "$dest"
    mount -o remount,bind,ro,nosuid,dev,noexec "$dest"
done
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,nosuid,noexec devpts /buildroot/dev/pts
ln -s pts/ptmx /buildroot/dev/ptmx
mount -t tmpfs -o size=16m,mode=1777,nosuid,nodev,noexec tmpfs /buildroot/dev/shm
mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev,noexec tmpfs /buildroot/run
exec /usr/bin/setpriv --bounding-set=-sys_admin,-setpcap /obsr-builder-runner "$@""#;

fn bind(command: &mut Command, source: &Path, target: &str, options: &str) -> Result<()> {
    let path = source.to_str().context("non-UTF-8 Podman bind path")?;
    ensure!(
        source.is_absolute() && !path.contains(':'),
        "unsupported Podman bind path {path}"
    );
    command.args(["--volume", &format!("{path}:{target}:{options}")]);
    Ok(())
}

impl ContainerLauncher for Podman {
    fn launch(&mut self, request: ContainerLaunch<'_>) -> Result<ContainerConnection> {
        self.check_directory(request.root)?;
        ensure!(
            request.objects.is_none() == (request.args[1] == "enter"),
            "only install and build may receive the object file"
        );
        let cpu = request.budget.cpu_millis;
        let cpus = format!("{}.{:03}", cpu / 1000, cpu % 1000);
        let memory = request.budget.memory_bytes.to_string();
        let mut command = podman_command(self.tooling.path(), None);
        command.args([
            "run",
            "--rm",
            "--pull=never",
            "--interactive",
            "--name",
            request.run_id,
            "--hostname=obsr-local-root",
            "--network=none",
            "--no-hosts",
            "--dns=none",
            "--pid=private",
            "--ipc=private",
            "--shm-size=16m",
            "--uts=private",
            "--uidmap",
            ID_MAP,
            "--gidmap",
            ID_MAP,
            "--user=0:0",
            "--cgroupns=private",
            "--pids-limit=256",
            "--memory",
            &memory,
            "--memory-swap",
            &memory,
            "--cpus",
            &cpus,
            "--http-proxy=false",
            "--unsetenv-all",
            "--env",
            &format!("PATH={PATH}"),
            "--security-opt=no-new-privileges",
            "--read-only",
            "--read-only-tmpfs=false",
            "--image-volume=ignore",
            "--workdir=/",
            "--systemd=false",
            "--init=false",
            "--no-healthcheck",
            "--log-driver=none",
            "--signal-proxy=false",
            "--cap-drop=ALL",
            "--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID,SYS_CHROOT,KILL,SYS_ADMIN,SETPCAP",
        ]);
        if request.setfcap {
            command.arg("--cap-add=SETFCAP");
        }
        bind(
            &mut command,
            request.root,
            "/buildroot",
            "rw,exec,nosuid,nodev,private,Z",
        )?;
        bind(
            &mut command,
            &self.tooling.path().join("runner"),
            "/obsr-builder-runner",
            "ro,private,Z",
        )?;
        if let Some(objects) = request.objects {
            bind(&mut command, objects, "/objects", "ro,private,Z")?;
        }
        let child = command
            .args([
                "--entrypoint",
                "/usr/bin/sh",
                &self.image,
                "-ec",
                ROOT_SETUP,
                "launcher",
            ])
            .args(request.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .context("launch rootless Podman runner")?;
        let mut attached = AttachedPodman {
            name: request.run_id.to_owned(),
            tooling: Arc::clone(&self.tooling),
            child,
            exited: false,
            cleanup_started: false,
        };
        let pipes = attached
            .child
            .stdin
            .take()
            .zip(attached.child.stdout.take());
        let Some((input, output)) = pipes else {
            attached.remove().map_err(ReapError::new)?;
            bail!("Podman runner did not supply private pipes");
        };
        Ok(ContainerConnection::new(
            File::from(OwnedFd::from(input)),
            File::from(OwnedFd::from(output)),
            move |clean| attached.reap(clean),
        ))
    }
}

struct AttachedPodman {
    name: String,
    tooling: Arc<TempDir>,
    child: Child,
    exited: bool,
    cleanup_started: bool,
}

impl AttachedPodman {
    fn remove(&mut self) -> Result<()> {
        self.cleanup_started = true;
        let stop = if self.exited {
            Ok(())
        } else {
            // Stop the entire attach process group before removing by name; a
            // still-running rootless reexec could otherwise finish creation late.
            match kill_process_group(Pid::from_child(&self.child), Signal::KILL) {
                Ok(()) | Err(Errno::SRCH) => self
                    .wait_for_exit()
                    .map(|_| ())
                    .context("reap Podman attach process"),
                Err(error) => Err(error).context("stop Podman attach process group"),
            }
        };
        let removal = checked(
            podman_command(self.tooling.path(), Some("5s"))
                .args(["rm", "--force", "--ignore", "--time=0", "--", &self.name]),
            "remove local Podman container",
        );
        stop.and(removal)
    }

    fn wait_for_exit(&mut self) -> Result<ExitStatus> {
        let deadline = Instant::now() + REAP_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                self.exited = true;
                return Ok(status);
            }
            ensure!(Instant::now() < deadline, "Podman runner did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn reap(mut self, clean: bool) -> Result<()> {
        let exit = if clean {
            self.wait_for_exit().and_then(|status| {
                ensure!(status.success(), "Podman runner exited with {status}");
                Ok(())
            })
        } else {
            Ok(())
        };
        self.remove()?;
        exit
    }
}

impl Drop for AttachedPodman {
    fn drop(&mut self) {
        if !self.cleanup_started {
            let _ = self.remove();
        }
    }
}

#[derive(Debug)]
pub(super) struct Terminal {
    tty: File,
    original: Termios,
    size: Option<(u16, u16)>,
}

impl Terminal {
    pub(super) fn open() -> Result<Self> {
        let tty = File::from(
            open(
                "/dev/tty",
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .context("open the controlling terminal for build shell")?,
        );
        ensure!(
            tcgetpgrp(&tty)? == getpgrp(),
            "build shell requires a foreground terminal"
        );
        let original = tcgetattr(&tty)?;
        let mut raw = original.clone();
        raw.make_raw();
        tcsetattr(&tty, OptionalActions::Now, &raw).context("enable raw terminal mode")?;
        Ok(Self {
            tty,
            original,
            size: None,
        })
    }
}

impl PtyIo for Terminal {
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<PtyInput> {
        let size = match tcgetwinsize(&self.tty) {
            Ok(size) => (size.ws_row, size.ws_col),
            Err(Errno::IO | Errno::NXIO) => return Ok(PtyInput::Disconnect),
            Err(error) => return Err(error.into()),
        };
        if self.size != Some(size) {
            self.size = Some(size);
            return Ok(PtyInput::Resize {
                rows: size.0,
                cols: size.1,
            });
        }
        match self.tty.read(buf) {
            Ok(0) => Ok(PtyInput::Disconnect),
            Ok(count) => Ok(PtyInput::Data(count)),
            Err(error) if error.raw_os_error() == Some(Errno::IO.raw_os_error()) => {
                Ok(PtyInput::Disconnect)
            }
            Err(error) => Err(error),
        }
    }

    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tty.write(buf)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.tty, OptionalActions::Now, &self.original);
    }
}
