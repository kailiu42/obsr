//! Direct, per-attempt KVM boot of the pinned Yocto executor.

mod shares;
mod vsock;

use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read as _},
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileTypeExt as _, MetadataExt as _},
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::worker::v1::{CancelMode, ResourceGrant, ResourceTelemetry};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::{
    process::Command,
    sync::watch,
    time::{self, Instant},
};

use crate::{cgroup::JobCgroup, resources::MIB};

use super::{
    Release, Run, RunResult, UnreapedProcess,
    podman::{End, cancelled, control_stat, finish, monitor_disk, open_log, stream_log},
    workspace,
};

pub(super) use vsock::Channels;

const QEMU: &str = "/usr/bin/qemu-system-x86_64";
const MKFS: &str = "/sbin/mke2fs";
const ALLOCATE: &str = "/usr/bin/fallocate";
const GUEST_MEMORY_MIN: u64 = 128 * MIB;
const GUEST_DISK_MIN: u64 = 128 * MIB;
const MANIFEST_LIMIT: u64 = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MEMORY_OVERHEAD: u64 = 512 * MIB;

#[derive(Deserialize)]
struct Manifest {
    schema_version: u32,
    release: Release,
    platform: String,
    oci: Oci,
    guest: Guest,
}

#[derive(Deserialize)]
struct Oci {
    digest: String,
}

#[derive(Deserialize)]
struct Guest {
    kernel: Artifact,
    initramfs: Artifact,
    rootfs: Artifact,
}

#[derive(Deserialize)]
struct Artifact {
    file: String,
    sha256: String,
}

#[derive(Debug)]
pub(super) struct Kvm {
    virtiofsd: PathBuf,
    kernel: File,
    initramfs: File,
    rootfs: File,
}

#[derive(Debug)]
pub(super) struct Budget {
    cpus: u32,
    memory_mib: u64,
    disk_bytes: u64,
}

impl Budget {
    pub(super) fn from_grant(grant: &ResourceGrant) -> Result<Self> {
        let charged = grant
            .charged
            .as_ref()
            .context("missing KVM grant quantities")?;
        ensure!(
            (1..=255).contains(&grant.jobs)
                && grant.cpu_limit_millis > 0
                && charged.memory_bytes >= GUEST_MEMORY_MIN
                && charged.disk_bytes / 4 * 3 >= GUEST_DISK_MIN
                && charged.disk_bytes <= i64::MAX as u64,
            "Yocto grant cannot be fulfilled by a KVM guest"
        );
        Ok(Self {
            cpus: grant.jobs,
            memory_mib: charged.memory_bytes / MIB,
            disk_bytes: charged.disk_bytes,
        })
    }

    fn disk_split(&self, inputs: u64) -> Option<(u64, u64)> {
        let remaining = self.disk_bytes.checked_sub(inputs)?;
        // Reserve space in the same grant for host-side staging and for
        // filesystem metadata. Round the ext4 device down to whole MiB.
        let work = (remaining / 4 * 3 / MIB) * MIB;
        let output = (remaining - work).checked_sub(16 * MIB)?;
        (work >= GUEST_DISK_MIN).then_some((work, output))
    }
}

impl Kvm {
    pub(super) async fn probe(virtiofsd: &Path) -> Result<()> {
        ensure!(
            cfg!(target_arch = "x86_64"),
            "Yocto KVM requires an x86_64 host"
        );
        ensure!(
            !rustix::process::geteuid().is_root(),
            "Yocto KVM must run as an unprivileged user"
        );
        for path in ["/dev/kvm", "/dev/vhost-vsock"] {
            let device = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("opening Yocto KVM device {path}"))?;
            ensure!(
                device.metadata()?.file_type().is_char_device(),
                "{path} is not a device"
            );
        }
        for (program, arg) in [(QEMU, "--version"), (MKFS, "-V"), (ALLOCATE, "--version")] {
            checked(command(program).arg(arg), program).await?;
        }
        let _channels = Channels::bind().context("probing host AF_VSOCK listeners")?;
        shares::probe(virtiofsd).await
    }

    pub(super) fn load(
        manifest: &Path,
        digest: &str,
        release: Release,
        virtiofsd: PathBuf,
    ) -> Result<Self> {
        let mut bytes = Vec::new();
        trusted_file(manifest)?
            .take(MANIFEST_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MANIFEST_LIMIT,
            "oversized Yocto release manifest"
        );
        let spec: Manifest =
            serde_json::from_slice(&bytes).context("decoding Yocto release manifest")?;
        ensure!(
            spec.schema_version == 1
                && spec.platform == "linux/amd64"
                && spec.release == release
                && spec.oci.digest == digest,
            "Yocto guest manifest does not match the configured release and OCI digest"
        );
        let dir = manifest
            .parent()
            .context("missing guest bundle directory")?;
        Ok(Self {
            virtiofsd,
            kernel: verify(dir, &spec.guest.kernel)?,
            initramfs: verify(dir, &spec.guest.initramfs)?,
            rootfs: verify(dir, &spec.guest.rootfs)?,
        })
    }

    pub(super) async fn run(
        &self,
        spec: Run<'_>,
        channels: &Channels,
        mut stop: watch::Receiver<CancelMode>,
    ) -> Result<RunResult> {
        let budget = Budget::from_grant(spec.grant)?;
        let started = Instant::now();
        let mut stats = ResourceTelemetry::default();
        let result = async {
            let inputs = workspace::usage(spec.workspace)?;
            let Some((disk, output)) = budget.disk_split(inputs) else {
                return Ok(End::DiskLimit);
            };
            let drive = prepare_disk(&spec, disk).await?;
            let mut shares = shares::start(&spec, &self.virtiofsd).await?;
            let mut qemu = self.qemu(&spec, &budget, channels, drive.as_file());
            shares.qemu_args(&mut qemu);
            let (serial_log, log_budget) = open_log(&spec)?;
            let (diagnostic_log, _) = open_log(&spec)?;
            let mut vm = qemu.spawn().context("starting Yocto QEMU")?;
            let serial = vm.stdout.take().context("missing QEMU serial console")?;
            let stderr = vm.stderr.take().context("missing QEMU stderr")?;
            let diagnostics = (log_budget / 4).min(16 * 1024);
            let workspace = spec.workspace;
            let session = async move {
                let work = workspace.join("work");
                let wire = channels.serve(workspace, &work, output);
                tokio::pin!(wire);
                let guest = tokio::select! {
                    biased;
                    result = &mut wire => result,
                    status = vm.wait() => {
                        ensure!(status?.success(), "QEMU exited abnormally before the guest result");
                        time::timeout(Duration::from_secs(2), &mut wire).await
                            .context("QEMU exited without a guest result")?
                    }
                    result = shares.exited() => {
                        // QEMU can close its virtiofs connection before its
                        // exit is visible to wait(). Preserve the exit reason.
                        let Ok(status) = time::timeout(Duration::from_secs(2), vm.wait()).await else {
                            result?;
                            bail!("Yocto virtiofsd stopped during a build");
                        };
                        ensure!(status?.success(), "QEMU exited abnormally before the guest result");
                        time::timeout(Duration::from_secs(2), &mut wire).await
                            .context("QEMU exited without a guest result")?
                    }
                };
                let guest = match guest {
                    Ok(guest) => guest,
                    Err(error)
                        if error.downcast_ref::<io::Error>().is_some_and(|error| {
                            matches!(
                                error.kind(),
                                io::ErrorKind::InvalidData
                                    | io::ErrorKind::UnexpectedEof
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::ConnectionReset
                            )
                        }) =>
                    {
                        return Ok(End::InvalidGuestResult);
                    }
                    Err(error) => return Err(error),
                };
                ensure!(
                    vm.wait().await?.success(),
                    "QEMU failed while shutting down"
                );
                Ok(End::Guest(guest.status, guest.stdout))
            };
            let (end, serial, stderr) = tokio::join!(
                session,
                stream_log(serial, serial_log, log_budget - diagnostics),
                stream_log(stderr, diagnostic_log, diagnostics),
            );
            serial?;
            stderr?;
            end
        };
        let end = tokio::select! {
            biased;
            mode = cancelled(&mut stop) => Ok(End::Cancelled(mode)),
            () = time::sleep_until(started + spec.build_timeout) => Ok(End::Timeout),
            result = result => result,
            result = monitor_disk(&spec, budget.disk_bytes, &mut stats) => result,
        };
        spec.group
            .reap(spec.kill_grace)
            .await
            .context(UnreapedProcess)?;
        stats.main_wall_ms = u64::try_from(started.elapsed().as_millis()).ok();
        stats.main_cpu_ms =
            control_stat(spec.group, "cpu.stat", "usage_usec").map(|usec| usec / 1000);
        stats.memory_peak_bytes = fs::read_to_string(spec.group.path().join("memory.peak"))
            .ok()
            .and_then(|value| value.trim().parse().ok());
        stats.oom_kills = spec.group.oom_kills();
        // An observed OOM is a resource failure, not a broken host. Do not
        // publish reports from an attempt whose VM was forcibly terminated.
        let end = match end {
            Err(_) if stats.oom_kills.unwrap_or_default() > 0 => End::InvalidGuestResult,
            result => result?,
        };
        Ok(finish(end, stats))
    }

    fn qemu(&self, spec: &Run<'_>, budget: &Budget, channels: &Channels, drive: &File) -> Command {
        let mut cmd = job_command(Path::new(QEMU), spec.group);
        cmd.current_dir(spec.workspace)
            .args([
                "-no-user-config", "-nodefaults", "-no-reboot", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-nic", "none",
                "-machine", "q35,memory-backend=mem", "-accel", "kvm", "-cpu", "host",
                "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                "-m", &format!("{}M", budget.memory_mib),
                "-object", &format!("memory-backend-memfd,id=mem,size={}M,share=on", budget.memory_mib),
                "-smp", &budget.cpus.to_string(),
                "-device", &format!("vhost-vsock-pci,guest-cid={}", channels.cid()),
            ])
            .arg("-kernel").arg(fd_path(&self.kernel))
            .arg("-initrd").arg(fd_path(&self.initramfs))
            .args(["-append", &format!(
                "root=/dev/vda rootfstype=ext4 ro init=/opt/obsr/guest/init console=ttyS0 quiet loglevel=4 panic=1 \
                obsr.mode=build obsr.share=layers obsr.share=bitbake obsr.share=downloads \
                obsr.output={} obsr.progress={}",
                channels.output_port(), channels.progress_port(),
            )])
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        block(&mut cmd, "rootfs", &self.rootfs, true);
        block(&mut cmd, "workspace", drive, false);
        cmd
    }
}

fn trusted_file(path: &Path) -> Result<File> {
    let fd = openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .with_context(|| format!("opening Yocto release file {}", path.display()))?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.len() > 0
            && (meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw()),
        "Yocto release files must be nonempty regular files owned by root or the worker"
    );
    ensure!(
        meta.mode() & 0o022 == 0,
        "Yocto release files are writable by other users"
    );
    Ok(file)
}

fn verify(dir: &Path, artifact: &Artifact) -> Result<File> {
    let path = Path::new(&artifact.file);
    ensure!(
        artifact
            .file
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
            && matches!(path.components().next(), Some(Component::Normal(_))),
        "invalid Yocto guest manifest filename"
    );
    let path = dir.join(path);
    let mut file = trusted_file(&path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let len = file.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        digest.update(&buffer[..len]);
    }
    ensure!(
        hex::encode(digest.finalize()) == artifact.sha256,
        "Yocto guest checksum mismatch: {}",
        path.display()
    );
    Ok(file)
}

fn fd_path(file: &File) -> String {
    // QEMU sees the verified inode even if the administrator replaces the
    // release directory while the worker is running. Never re-resolve it.
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

fn block(cmd: &mut Command, name: &str, file: &File, readonly: bool) {
    let block = serde_json::json!({
        "driver": "raw", "node-name": name, "read-only": readonly,
        "file": {
            "driver": "file", "filename": fd_path(file), "read-only": readonly,
            "cache": {"direct": true},
        },
    });
    cmd.args([
        "-blockdev",
        &block.to_string(),
        "-device",
        &format!("virtio-blk-pci,drive={name}"),
    ]);
}

async fn prepare_disk(spec: &Run<'_>, bytes: u64) -> Result<tempfile::NamedTempFile> {
    let seed = tempfile::tempdir_in(spec.workspace)?;
    tokio::fs::write(seed.path().join("request.json"), spec.request).await?;
    // Drop the block device with the VM, before the common collector makes a
    // verified upload copy of its staged artifacts.
    let file = tempfile::NamedTempFile::new_in(spec.workspace)?;
    checked(
        job_command(Path::new(ALLOCATE), spec.group)
            .args(["-l", &bytes.to_string()])
            .arg(file.path()),
        "preallocating the Yocto job disk",
    )
    .await?;
    checked(
        job_command(Path::new(MKFS), spec.group)
            .args(["-q", "-F", "-t", "ext4", "-m", "0", "-E", "nodiscard", "-d"])
            .arg(seed.path())
            .arg(file.path()),
        "formatting the Yocto job disk",
    )
    .await?;
    Ok(file)
}

pub(super) fn command(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    cmd
}

fn job_command(program: &Path, group: &JobCgroup) -> Command {
    // No QEMU or namespace helper code runs outside the attempt cgroup. The
    // parent check closes the race before setpriv installs PDEATHSIG.
    let mut cmd = command("/usr/bin/setpriv");
    cmd.args([
        "--pdeathsig",
        "KILL",
        "--no-new-privs",
        "--",
        "/bin/sh",
        "-eu",
        "-c",
        r#"[ "$PPID" = "$1" ]; printf '%s\n' "$$" >"$2/cgroup.procs"; shift 2; exec "$@""#,
        "obsr-yocto-kvm",
        &std::process::id().to_string(),
    ])
    .arg(group.path())
    .arg(program);
    cmd
}

async fn checked(cmd: &mut Command, operation: &str) -> Result<()> {
    let status = time::timeout(CONTROL_TIMEOUT, cmd.status())
        .await
        .with_context(|| format!("{operation} timed out"))?
        .with_context(|| operation.to_owned())?;
    ensure!(status.success(), "{operation} failed: {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use obsr_proto::worker::v1::ResourceVector;
    use serde_json::json;

    use super::*;

    #[test]
    fn refuses_mismatched_bundle_and_never_reopens_verified_files_by_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let artifact = |name: &str, bytes: &[u8]| -> Result<_> {
            fs::write(dir.path().join(name), bytes)?;
            Ok(json!({"file": name, "sha256": hex::encode(Sha256::digest(bytes))}))
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let manifest = dir.path().join("manifest.json");
        fs::write(
            &manifest,
            serde_json::to_vec(&json!({
                "schema_version": 1, "release": "kirkstone", "platform": "linux/amd64",
                "oci": {"digest": digest},
                "guest": {
                    "kernel": artifact("kernel", b"verified kernel")?,
                    "initramfs": artifact("initrd", b"verified initramfs")?,
                    "rootfs": artifact("rootfs", b"verified rootfs")?,
                },
            }))?,
        )?;
        let load = |release, digest| Kvm::load(&manifest, digest, release, PathBuf::new());
        assert!(load(Release::Scarthgap, &digest).is_err());
        assert!(load(Release::Kirkstone, "different digest").is_err());
        let backend = load(Release::Kirkstone, &digest)?;
        fs::rename(dir.path().join("kernel"), dir.path().join("old"))?;
        fs::write(dir.path().join("kernel"), b"replacement kernel")?;
        assert!(load(Release::Kirkstone, &digest).is_err());
        let mut bytes = [0; 15];
        backend.kernel.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"verified kernel");
        Ok(())
    }

    #[test]
    fn guest_and_staged_output_fit_in_the_grant_after_downloads() -> Result<()> {
        let mut grant = ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 2000,
                memory_bytes: 512 * MIB + 1,
                disk_bytes: 1024 * MIB,
            }),
            cpu_limit_millis: 1500,
            jobs: 2,
        };
        let budget = Budget::from_grant(&grant)?;
        let inputs = 128 * MIB;
        let (work, stage) = budget
            .disk_split(inputs)
            .context("test budget cannot fit")?;
        assert!(work + stage + inputs < budget.disk_bytes);
        assert_eq!(budget.memory_mib, 512);
        assert_eq!(budget.cpus, 2);
        assert!(budget.disk_split(1024 * MIB).is_none());
        grant.jobs = 256;
        assert!(Budget::from_grant(&grant).is_err());
        Ok(())
    }
}
