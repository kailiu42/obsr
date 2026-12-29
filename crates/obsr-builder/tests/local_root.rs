// SPDX-License-Identifier: GPL-2.0-or-later
//! Persistent local build and terminal acceptance on Linux x86_64.
//!
//! Prepare `OBSR_LEAP_PATCH_FIXTURE` using `fixtures/leap_patch/prepare.sh` as
//! for `leap_patch.rs`.
//! For rootless Podman, pull the pinned Leap image ahead of time. Use cgroup v2
//! with delegated CPU, memory and pids controllers and subordinate UID/GID ranges.
//! Set `OBSR_LOCAL_PODMAN_ROOTS` to a capped, reflink-capable filesystem with
//! `baseline`, `working`, and `pristine` subdirectories writable by the calling
//! user and mounted `rw,exec,nosuid,nodev`. The cap must be visible via statvfs.
//! Podman must allow private proc, devpts and tmpfs mounts in a
//! rootless container's user namespace. Neither test uses an emulation fallback.
//!
//! Run the matching acceptance test by name with
//! `cargo test -p obsr-builder --test local_root <filter> -- --ignored --nocapture --test-threads=1`.
//! The project KVM acceptance runs separately as `--test local_root_kvm`.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[allow(dead_code)] // This test uses the shared lock, extraction and metadata, not Docker replay.
#[path = "fixtures/leap_patch/support.rs"]
mod fixture;
#[path = "local_root/native_alpine.rs"]
mod native_alpine;
#[path = "local_root/native_arch.rs"]
mod native_arch;
#[path = "local_root/native_debian.rs"]
mod native_debian;

use std::{
    borrow::Cow,
    collections::VecDeque,
    env,
    fs::{self, File},
    io::{self, BufReader, Read, Seek as _, Write},
    os::fd::OwnedFd,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use fixture::{ARCH, BOOTSTRAP, DISK, Fixture, IMAGE, LOCK, MEMORY, has_log_line, log_tail};
use obsr_builder::{
    kvm::BootPlan,
    local::{
        Backend, ContainerConnection, ContainerLaunch, ContainerLauncher, Dependency, FreshRoot,
        InputObject, InstallFlags, LocalBudget, LocalCancellation, LocalEvent, LocalProfile,
        LocalRun, PtyInput, PtyIo, PublicInputs, PublicOrigin, RootIdentity, Session, ShellExit,
        Source, VerifiedOutputs, WorkRoot, enter,
    },
};
use obsr_proto::builder::v1::{Blob, ExecutionProfile, IsolationClass};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir, tempdir_in};

const PROFILE: &str = "leap16-local-root-fixture";
const PROJECT: &str = "openSUSE:Leap:16.0";
const LOCAL_ID: &str = "leap-patch-local";
// Match the first 65,536 IDs from `podman unshare`, including container root
// and the `nobody` ID used by the Leap filesystem.
const ID_MAP: &str = "0:0:65536";
const WALL: Duration = Duration::from_secs(240);
const TERMINAL_WALL: Duration = Duration::from_secs(45);

#[derive(Clone, Copy, Debug)]
enum CheckCase {
    Fails,
    Skipped,
    Passes,
}

impl CheckCase {
    const ALL: [Self; 3] = [Self::Fails, Self::Skipped, Self::Passes];

    fn run(
        self,
        inputs: PublicInputs,
        profile: LocalProfile,
        budget: LocalBudget,
    ) -> Result<LocalRun> {
        let (snapshot, override_checks) = self.policy();
        LocalRun::new_with_checks(inputs, profile, budget, snapshot, override_checks)
    }

    fn policy(self) -> (Option<bool>, Option<bool>) {
        match self {
            Self::Fails => (Some(true), None),
            Self::Skipped => (Some(true), Some(false)),
            Self::Passes => (Some(false), Some(true)),
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::Fails | Self::Skipped => "42",
            Self::Passes => "0",
        }
    }

    fn verify(
        self,
        result: Result<VerifiedOutputs>,
        log: &[u8],
        marker: &str,
        artifacts: &[&str],
    ) -> Result<()> {
        assert_check_marker(log, marker, !matches!(self, Self::Skipped))?;
        if matches!(self, Self::Fails) {
            let error = result.expect_err("enabled recipe checks must stop the build");
            ensure!(
                format!("{error:#}").contains("OUTCOME_RECIPE_FAILURE"),
                "expected {marker} to fail the recipe, got {error:#}:\n{}",
                log_tail(log)
            );
        } else {
            let outputs =
                result.with_context(|| format!("{self:?} {marker}:\n{}", log_tail(log)))?;
            assert_artifacts(&outputs, artifacts)?;
        }
        Ok(())
    }
}

fn assert_check_marker(log: &[u8], marker: &str, expected: bool) -> Result<()> {
    ensure!(
        has_log_line(log, marker) == expected,
        "expected marker {marker} to be {}:\n{}",
        if expected { "present" } else { "absent" },
        log_tail(log)
    );
    Ok(())
}

fn assert_artifacts(outputs: &VerifiedOutputs, names: &[&str]) -> Result<()> {
    for name in names {
        let path = outputs.path().join(name);
        let metadata = path
            .metadata()
            .with_context(|| format!("missing verified artifact {name}"))?;
        ensure!(
            metadata.is_file() && metadata.len() > 0,
            "empty or invalid artifact {name}"
        );
    }
    Ok(())
}

fn source_bytes(name: &str, contents: &[u8]) -> Result<Source> {
    let mut file = tempfile::tempfile()?;
    file.write_all(contents)?;
    file.rewind()?;
    Ok(Source {
        name: name.into(),
        md5: None,
        object: InputObject {
            file,
            size_bytes: u64::try_from(contents.len())?,
            sha256: Sha256::digest(contents).into(),
        },
    })
}

fn budget(kvm: bool) -> LocalBudget {
    LocalBudget {
        cpu_millis: 2_000,
        memory_bytes: MEMORY + if kvm { 128 * 1024 * 1024 } else { 0 },
        disk_bytes: DISK,
        root_bytes: DISK + if kvm { 256 * 1024 * 1024 } else { 0 },
        jobs: 2,
        wall_timeout: WALL,
        handshake_timeout: Duration::from_secs(15),
        heartbeat_timeout: Duration::from_secs(30),
        log_idle_timeout: Duration::from_secs(90),
        max_log_bytes: 8 * 1024 * 1024,
        max_output_bytes: 32 * 1024 * 1024,
        max_output_files: 32,
    }
}

fn required_path(name: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(
        env::var_os(name).with_context(|| format!("set {name}"))?,
    ))
}

fn open_object(path: &Path, blob: &Blob) -> Result<InputObject> {
    let file =
        File::open(path).with_context(|| format!("open fixture object {}", path.display()))?;
    Ok(InputObject {
        file,
        size_bytes: blob.size_bytes,
        sha256: blob.sha256.as_slice().try_into()?,
    })
}

fn inputs(fixture: &mut Fixture) -> Result<PublicInputs> {
    let cache = required_path("OBSR_LEAP_PATCH_FIXTURE")?;
    let source_dir = fixture.work.path().join("source");
    let recipe_path = source_dir.join("patch.spec");
    let mut recipe = String::new();
    let spec = fixture.spec(
        LOCAL_ID,
        ExecutionProfile {
            profile_id: PROFILE.into(),
            isolation: IsolationClass::Container.into(),
        },
        true,
        |original| {
            recipe = original.replacen(
                "\n%build\n",
                "\n%build\nprintf '%s\\n' obsr-recipe-wrote-this > /obsr-build/local-root-marker\n",
                1,
            );
            Cow::Borrowed(original)
        },
    )?;
    fs::write(&recipe_path, &recipe)?;
    let input = spec.inputs.context("missing fixture inputs")?;
    let object = |id| {
        input
            .objects
            .iter()
            .find(|blob| blob.id == id)
            .context("missing fixture object")
    };
    let plan = input.install.context("missing fixture install plan")?;
    let preinstall = plan.preinstall.context("missing fixture preinstall list")?;
    let mut sources = Vec::new();
    for source in input.sources.context("missing fixture sources")?.entries {
        let object = if source.name == "patch.spec" {
            InputObject {
                file: File::open(&recipe_path)?,
                size_bytes: u64::try_from(recipe.len())?,
                sha256: Sha256::digest(recipe.as_bytes()).into(),
            }
        } else {
            open_object(&source_dir.join(&source.name), object(source.object_id)?)?
        };
        sources.push(Source {
            name: source.name,
            object,
            md5: None,
        });
    }
    let entries = input
        .dependencies
        .context("missing fixture dependencies")?
        .entries;
    let runscripts = plan
        .runscripts
        .map(|list| {
            list.object_ids
                .iter()
                .map(|id| {
                    entries
                        .iter()
                        .find(|dep| dep.object_id == *id)
                        .and_then(|dep| dep.nevra.as_ref())
                        .map(|nevra| nevra.name.clone())
                        .context("missing fixture runscripts dependency")
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let mut dependencies = Vec::with_capacity(entries.len());
    for dep in entries {
        let nevra = dep.nevra.context("missing fixture NEVRA")?;
        let filename = dep
            .binary
            .as_ref()
            .context("missing fixture RPM filename")?;
        dependencies.push(Dependency {
            name: nevra.name,
            epoch: nevra.epoch,
            version: nevra.version,
            release: nevra.release,
            arch: nevra.arch,
            object: open_object(&cache.join(filename), object(dep.object_id)?)?,
            binary: dep.binary,
            hdrmd5: None,
            origin: PublicOrigin {
                project: Some(PROJECT.into()),
                repository: Some("standard".into()),
                package: None,
                architecture: Some(ARCH.into()),
            },
            flags: InstallFlags {
                preinstall: preinstall.object_ids.contains(&dep.object_id),
                ..InstallFlags::default()
            },
        });
    }
    Ok(PublicInputs {
        local_id: LOCAL_ID.into(),
        project: PROJECT.into(),
        repository: "standard".into(),
        package: "patch".into(),
        flavor: None,
        architecture: ARCH.into(),
        recipe: "patch.spec".into(),
        config: None,
        sources,
        dependencies,
        runscripts,
    })
}

fn checked(command: &mut Command) -> Result<()> {
    let status = command.status()?;
    ensure!(status.success(), "{command:?} failed: {status}");
    Ok(())
}

fn podman_unshare() -> Command {
    let mut command = Command::new("podman");
    command.arg("unshare");
    command
}

struct OciRoot(TempDir);

impl OciRoot {
    fn new(mount: &Path) -> Result<Self> {
        let root = Self(tempdir_in(mount.canonicalize()?)?);
        fs::set_permissions(root.0.path(), fs::Permissions::from_mode(0o755))?;
        Ok(root)
    }
}

impl Drop for OciRoot {
    fn drop(&mut self) {
        // The snapshot includes files owned by subordinate IDs on the host.
        let _ = podman_unshare()
            .args(["rm", "-rf", "--"])
            .arg(self.0.path())
            .status();
    }
}

enum Root {
    Raw { path: PathBuf, file: File },
    Directory(OciRoot),
}

impl Root {
    fn raw(path: PathBuf) -> Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Self::Raw { path, file })
    }

    fn directory(mount: &Path) -> Result<Self> {
        Ok(Self::Directory(OciRoot::new(mount)?))
    }

    fn fresh(&self) -> FreshRoot<'_> {
        match self {
            Self::Raw { file, .. } => FreshRoot::raw(file),
            Self::Directory(root) => FreshRoot::directory(root.0.path()),
        }
    }

    fn work(&self, identity: RootIdentity) -> WorkRoot<'_> {
        match self {
            Self::Raw { file, .. } => WorkRoot::raw(file, identity),
            Self::Directory(root) => WorkRoot::directory(root.0.path(), identity),
        }
    }

    fn snapshot(&self, target: &Path) -> Result<Self> {
        match self {
            Self::Raw { path, .. } => {
                checked(
                    Command::new("cp")
                        .args(["--reflink=always", "--"])
                        .arg(path)
                        .arg(target),
                )?;
                let file = File::options().read(true).write(true).open(target)?;
                Ok(Self::Raw {
                    path: target.into(),
                    file,
                })
            }
            Self::Directory(root) => {
                let snapshot = OciRoot::new(target)?;
                checked(
                    podman_unshare()
                        .args(["cp", "-a", "--reflink=always", "--"])
                        .arg(root.0.path().join("."))
                        .arg(snapshot.0.path()),
                )?;
                Ok(Self::Directory(snapshot))
            }
        }
    }

    fn fingerprint(&self) -> Result<[u8; 32]> {
        match self {
            Self::Raw { path, .. } => fingerprint(File::open(path)?),
            Self::Directory(root) => {
                let mut tar = podman_unshare()
                    .args([
                        "tar",
                        "--format=pax",
                        "--sort=name",
                        "--numeric-owner",
                        "--xattrs",
                        "--xattrs-include=*",
                        "--pax-option=delete=atime,delete=ctime,exthdr.name=%d/PaxHeaders/%f",
                        "-cf",
                        "-",
                        "-C",
                    ])
                    .arg(root.0.path())
                    .arg(".")
                    .stdout(Stdio::piped())
                    .spawn()?;
                let digest = fingerprint(tar.stdout.take().context("snapshot tar stdout")?);
                let status = tar.wait()?;
                ensure!(status.success(), "could not fingerprint OCI root: {status}");
                digest
            }
        }
    }
}

fn fingerprint(mut reader: impl Read) -> Result<[u8; 32]> {
    let mut buffer = [0; 32 * 1024];
    let mut digest = Sha256::new();
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(digest.finalize().into());
        }
        digest.update(&buffer[..count]);
    }
}

struct Podman {
    runner: PathBuf,
    image: String,
}

const ROOT_SETUP: &str = r#"mount --make-rprivate /
mkdir -p /buildroot/proc /buildroot/run /buildroot/dev/pts /buildroot/dev/shm
mount -t proc -o ro,nosuid,nodev,noexec proc /buildroot/proc
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,nosuid,noexec devpts /buildroot/dev/pts
if ! test -L /buildroot/dev/ptmx; then ln -s pts/ptmx /buildroot/dev/ptmx; fi
mount -t tmpfs -o size=16m,mode=1777,nosuid,nodev,noexec tmpfs /buildroot/dev/shm
mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev,noexec tmpfs /buildroot/run
exec /usr/bin/setpriv --bounding-set=-sys_admin,-setpcap /obsr-builder-runner "$@""#;

fn bind(command: &mut Command, source: &Path, destination: &str, options: &str) -> Result<()> {
    let source = source.to_str().context("non-UTF-8 Podman bind path")?;
    ensure!(
        !source.contains(':'),
        "unsupported Podman bind path {source}"
    );
    command.args(["--volume", &format!("{source}:{destination}:{options}")]);
    Ok(())
}

struct AttachedPodman {
    name: String,
    child: Child,
    reaped: bool,
}

impl AttachedPodman {
    fn remove(&mut self) -> Result<()> {
        // Stop the attach client first so it cannot complete a partial launch
        // after the explicit removal.
        let _ = self.child.kill();
        self.child.wait()?;
        let removed = checked(Command::new("timeout").args([
            "--kill-after=1s",
            "5s",
            "podman",
            "rm",
            "--force",
            "--ignore",
            &self.name,
        ]));
        self.reaped = true;
        removed
    }

    fn reap(mut self, clean: bool) -> Result<()> {
        if !clean {
            return self.remove();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                ensure!(status.success(), "local runner exited with {status}");
                self.reaped = true;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        bail!("Podman did not exit after the local operation completed")
    }
}

impl Drop for AttachedPodman {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.remove();
        }
    }
}

impl ContainerLauncher for Podman {
    fn launch(&mut self, request: ContainerLaunch<'_>) -> Result<ContainerConnection> {
        ensure!(
            request.objects.is_none() == (request.args[1] == "enter"),
            "only install and build may receive the object file"
        );
        let cpu = request.budget.cpu_millis;
        let cpus = format!("{}.{:03}", cpu / 1000, cpu % 1000);
        let mut command = Command::new("podman");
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
            "--pid=private",
            "--uidmap",
            ID_MAP,
            "--gidmap",
            ID_MAP,
            "--user=0:0",
            "--cgroupns=private",
            "--pids-limit=256",
            "--memory",
            &request.budget.memory_bytes.to_string(),
            "--memory-swap",
            &request.budget.memory_bytes.to_string(),
            "--cpus",
            &cpus,
            "--http-proxy=false",
            "--unsetenv-all",
            "--env=PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--read-only-tmpfs=false",
            "--systemd=false",
            "--cap-drop=ALL",
        ]);
        for cap in [
            "CHOWN",
            "DAC_OVERRIDE",
            "FOWNER",
            "SETGID",
            "SETUID",
            "SYS_CHROOT",
            "KILL",
            "SYS_ADMIN",
            "SETPCAP",
        ] {
            command.args(["--cap-add", cap]);
        }
        if request.setfcap {
            command.arg("--cap-add=SETFCAP");
        }
        bind(
            &mut command,
            request.root,
            "/buildroot",
            "rw,exec,nosuid,nodev,private,z",
        )?;
        for device in ["null", "zero", "random", "urandom", "tty"] {
            let source = format!("/dev/{device}");
            bind(
                &mut command,
                Path::new(&source),
                &format!("/buildroot{source}"),
                "ro,dev,private",
            )?;
        }
        bind(
            &mut command,
            &self.runner,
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
            .spawn()?;
        let mut attached = AttachedPodman {
            name: request.run_id.into(),
            child,
            reaped: false,
        };
        let input = attached.child.stdin.take().context("Podman stdin")?;
        let output = attached.child.stdout.take().context("Podman stdout")?;
        Ok(ContainerConnection::new(
            File::from(OwnedFd::from(input)),
            File::from(OwnedFd::from(output)),
            move |clean| attached.reap(clean),
        ))
    }
}

enum Harness<'a> {
    Kvm(&'a BootPlan),
    Oci(Podman),
}

impl Harness<'_> {
    fn backend(&mut self) -> Backend<'_> {
        match self {
            Self::Kvm(bundle) => Backend::Kvm(bundle),
            Self::Oci(launcher) => Backend::Container(launcher),
        }
    }

    fn observe<T>(
        &mut self,
        staging: &Path,
        run: impl FnOnce(Session<'_>) -> Result<T>,
    ) -> (Result<T>, Vec<u8>) {
        let mut log = Vec::new();
        let result = run(Session {
            backend: self.backend(),
            cancellation: &LocalCancellation::default(),
            events: &mut |event| {
                if let LocalEvent::Log(bytes) = event {
                    log.extend_from_slice(bytes);
                }
            },
            staging,
        });
        (result, log)
    }
}

#[derive(Clone, Copy)]
enum TerminalAction {
    Bytes(&'static [u8]),
    Resize,
    Disconnect,
    Cancel,
}

struct Script<'a> {
    steps: VecDeque<(&'static [u8], TerminalAction)>,
    output: Vec<u8>,
    cancellation: &'a LocalCancellation,
}

impl PtyIo for Script<'_> {
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<PtyInput> {
        let Some(&(ready, action)) = self.steps.front() else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        if !ready.is_empty() && !self.output.windows(ready.len()).any(|bytes| bytes == ready) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.steps.pop_front();
        match action {
            TerminalAction::Bytes(bytes) => {
                let count = bytes.len().min(buf.len());
                buf[..count].copy_from_slice(&bytes[..count]);
                if count < bytes.len() {
                    self.steps
                        .push_front((b"", TerminalAction::Bytes(&bytes[count..])));
                }
                Ok(PtyInput::Data(count))
            }
            TerminalAction::Resize => Ok(PtyInput::Resize { rows: 31, cols: 93 }),
            TerminalAction::Disconnect => Ok(PtyInput::Disconnect),
            TerminalAction::Cancel => {
                self.cancellation.cancel();
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }

    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
}

const PROBE: &[u8] = br#"if test "$(id -u)" = 399 && test "$(id -g)" = 399 && test -t 0 && test -t 1 && test "$(stty size)" = '31 93' && test ! -e /objects && test ! -e /obsr-builder-runner && awk '/^CapEff:/ { good = ($2 ~ /^0+$/) } END { exit !good }' /proc/self/status && awk -F: 'NR > 2 && $1 !~ /^[[:space:]]*lo$/ {exit 1}' /proc/net/dev && grep -Fxq obsr-recipe-wrote-this /obsr-build/local-root-marker; then printf '%s%s\n' OBSR_ PROBE_OK; else exit 91; fi
"#;
const INTERRUPT: &[u8] = br#"sh -c 'trap "printf \"%s%s\\n\" OBSR_ INTERRUPTED; exit 73" INT; printf "%s%s\n" OBSR_ FOREGROUND_READY; while :; do sleep 60; done'
"#;
const WAIT: &[u8] = br#"printf '%s%s\n' OBSR_ WAITING; sleep 180
"#;

fn terminal(
    harness: &mut Harness<'_>,
    root: WorkRoot<'_>,
    profile: &LocalProfile,
    mut budget: LocalBudget,
    staging: &Path,
    steps: impl IntoIterator<Item = (&'static [u8], TerminalAction)>,
) -> Result<(ShellExit, Vec<u8>)> {
    budget.wall_timeout = TERMINAL_WALL;
    let cancellation = LocalCancellation::default();
    let mut script = Script {
        steps: steps.into_iter().collect(),
        output: Vec::new(),
        cancellation: &cancellation,
    };
    let result = enter(
        root,
        profile.clone(),
        budget,
        Session {
            backend: harness.backend(),
            cancellation: &cancellation,
            events: &mut |_| {},
            staging,
        },
        &mut script,
    );
    let status = result
        .with_context(|| format!("local terminal transcript:\n{}", log_tail(&script.output)))?;
    Ok((status, script.output))
}

enum ReplayBackend {
    Kvm {
        agent: Vec<u8>,
        rpms: Vec<PathBuf>,
    },
    Oci {
        launcher: Podman,
        profile: LocalProfile,
    },
}

fn replay(
    backend: ReplayBackend,
    budget: LocalBudget,
    baseline: Root,
    working: &Path,
    pristine: &Path,
) -> Result<()> {
    let staging = tempdir()?;
    let mut fixture = Fixture::prepare(false)?;
    let mut public_inputs = inputs(&mut fixture)?;
    let plan;
    let (mut harness, profile, mut run, kvm_inputs) = match backend {
        ReplayBackend::Kvm { agent, rpms } => {
            for rpm in &rpms {
                add_project_rpm(&mut public_inputs, rpm)?;
            }
            let (run, selected) = LocalRun::new_kvm(
                public_inputs,
                budget,
                staging.path(),
                &LocalCancellation::default(),
                &agent,
            )?;
            plan = selected;
            (
                Harness::Kvm(&plan),
                LocalProfile::kvm(&plan),
                run,
                Some((agent, rpms)),
            )
        }
        ReplayBackend::Oci { launcher, profile } => {
            let run = LocalRun::new(public_inputs, profile.clone(), budget)?;
            (Harness::Oci(launcher), profile, run, None)
        }
    };
    let mut log = Vec::new();
    let clean = run.install(
        baseline.fresh(),
        Session {
            backend: harness.backend(),
            cancellation: &LocalCancellation::default(),
            events: &mut |event| {
                if let LocalEvent::Log(bytes) = event {
                    log.extend_from_slice(bytes);
                }
            },
            staging: staging.path(),
        },
    );
    let identity = clean
        .with_context(|| format!("install Leap root:\n{}", log_tail(&log)))?
        .identity();
    let original = baseline.fingerprint()?;
    for case in CheckCase::ALL {
        const PACKAGE: &str = "obsr-recipe-check";
        const SPEC: &str = "obsr-recipe-check.spec";
        let recipe = include_str!("fixtures/recipe_checks/obsr-recipe-check.spec")
            .replace("@CHECK_STATUS@", case.status());
        let mut input = inputs(&mut fixture)?;
        input.package = PACKAGE.into();
        input.recipe = SPEC.into();
        input.sources = vec![source_bytes(SPEC, recipe.as_bytes())?];
        let check = if let Some((agent, rpms)) = &kvm_inputs {
            for rpm in rpms {
                add_project_rpm(&mut input, rpm)?;
            }
            let (snapshot, override_checks) = case.policy();
            let (check, _) = LocalRun::new_kvm_with_checks(
                input,
                budget,
                staging.path(),
                &LocalCancellation::default(),
                agent,
                snapshot,
                override_checks,
            )?;
            check
        } else {
            case.run(input, profile.clone(), budget)?
        };
        // Directory snapshots use unique subdirectories; raw snapshots need a
        // distinct filename on the same reflink-capable filesystem.
        let raw_probe = match &baseline {
            Root::Raw { .. } => Some(tempdir_in(working.parent().context("raw root parent")?)?),
            Root::Directory(_) => None,
        };
        let raw_path = raw_probe.as_ref().map(|dir| dir.path().join("check.raw"));
        let probe = baseline.snapshot(raw_path.as_deref().unwrap_or(working))?;
        let (result, log) = harness.observe(staging.path(), |session| {
            check.build(probe.work(identity), session)
        });
        case.verify(
            result,
            &log,
            "obsr-rpm-recipe-check-ran",
            &[
                "obsr-recipe-check-1-1.noarch.rpm",
                "obsr-recipe-check-1-1.src.rpm",
            ],
        )?;
    }
    let working = baseline.snapshot(working)?;
    let pristine = baseline.snapshot(pristine)?;
    log.clear();
    let outputs = run.build(
        working.work(identity),
        Session {
            backend: harness.backend(),
            cancellation: &LocalCancellation::default(),
            events: &mut |event| {
                if let LocalEvent::Log(bytes) = event {
                    log.extend_from_slice(bytes);
                }
            },
            staging: staging.path(),
        },
    );
    let outputs = outputs.with_context(|| format!("build Leap patch:\n{}", log_tail(&log)))?;
    ensure!(
        has_log_line(&log, "# TOTAL: 45") && has_log_line(&log, "# FAIL:  0"),
        "pinned patch tests did not pass:\n{}",
        log_tail(&log)
    );
    for filename in [&fixture.binary, &fixture.source_rpm] {
        ensure!(
            outputs.path().join(filename).is_file(),
            "missing verified RPM {filename}"
        );
    }
    assert_eq!(
        baseline.fingerprint()?,
        original,
        "building the work copy changed the installed baseline"
    );
    assert_eq!(
        pristine.fingerprint()?,
        original,
        "building a sibling changed a pristine snapshot"
    );
    drop(outputs);
    let frozen;
    let reselected;
    if let (Some((agent, _)), Harness::Kvm(plan)) = (kvm_inputs, &harness) {
        frozen = tempdir()?;
        run.persist_kvm_inputs(frozen.path())?;
        reselected = obsr_builder::local::load_kvm_boot(
            frozen.path(),
            &LocalCancellation::default(),
            &agent,
        )?;
        assert_eq!(plan.identity(), reselected.identity());
        harness = Harness::Kvm(&reselected);
    }
    drop(run);
    fixture.work.close()?;
    ensure!(
        fs::read_dir(staging.path())?.next().is_none(),
        "build left staged objects behind"
    );

    let (result, transcript) = terminal(
        &mut harness,
        working.work(identity),
        &profile,
        budget,
        staging.path(),
        [
            (b"" as &[u8], TerminalAction::Resize),
            (b"", TerminalAction::Bytes(PROBE)),
            (b"OBSR_PROBE_OK", TerminalAction::Bytes(INTERRUPT)),
            (b"OBSR_FOREGROUND_READY", TerminalAction::Bytes(b"\x03")),
            (
                b"OBSR_INTERRUPTED",
                TerminalAction::Bytes(b"if test \"$?\" = 73; then exit 27; else exit 92; fi\n"),
            ),
        ],
    )?;
    assert_eq!(
        result,
        ShellExit::Code(27),
        "working root did not preserve build state, terminal isolation or Ctrl-C status:\n{}",
        log_tail(&transcript)
    );

    let (result, transcript) = terminal(
        &mut harness,
        pristine.work(identity),
        &profile,
        budget,
        staging.path(),
        [(
            b"" as &[u8],
            TerminalAction::Bytes(b"test ! -e /obsr-build/local-root-marker && exit 0; exit 93\n"),
        )],
    )?;
    assert_eq!(
        result,
        ShellExit::Code(0),
        "a separate pristine snapshot sees the build marker:\n{}",
        log_tail(&transcript)
    );

    for (action, message) in [
        (TerminalAction::Disconnect, "disconnected"),
        (TerminalAction::Cancel, "cancel"),
    ] {
        let error = terminal(
            &mut harness,
            working.work(identity),
            &profile,
            budget,
            staging.path(),
            [
                (b"" as &[u8], TerminalAction::Bytes(WAIT)),
                (b"OBSR_WAITING", action),
            ],
        )
        .expect_err("an abandoned terminal must not report success");
        ensure!(
            format!("{error:#}").contains(message),
            "wrong terminal failure: {error:#}"
        );
    }
    assert_eq!(
        baseline.fingerprint()?,
        original,
        "entering a work copy changed the installed baseline"
    );
    Ok(())
}

// Called by the extractor-aware local_root_kvm test executable.
#[allow(dead_code)]
pub(crate) fn local_kvm_build_and_reenter() -> Result<()> {
    let agent = fs::read(required_path("OBSR_LOCAL_KVM_TEST_AGENT")?)?;
    let paths =
        env::var_os("OBSR_LOCAL_KVM_PROJECT_RPMS").context("set OBSR_LOCAL_KVM_PROJECT_RPMS")?;
    let rpms = env::split_paths(&paths).collect();
    obsr_builder::kvm::check_host()?;
    let images = tempdir_in(required_path("OBSR_LOCAL_KVM_REFLINK_DIR")?)?;
    replay(
        ReplayBackend::Kvm { agent, rpms },
        budget(true),
        Root::raw(images.path().join("baseline.raw"))?,
        &images.path().join("working.raw"),
        &images.path().join("pristine.raw"),
    )
}

fn add_project_rpm(inputs: &mut PublicInputs, path: &Path) -> Result<()> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let metadata = rpm::PackageMetadata::parse(&mut BufReader::new(&file))?;
    let name = metadata.get_name()?;
    let size_bytes = file.metadata()?.len();
    let sha256 = fingerprint(File::open(path)?)?;
    if let Some(existing) = inputs.dependencies.iter_mut().find(|dep| dep.name == name) {
        ensure!(
            existing.object.sha256 == sha256,
            "project RPM {name} differs from the locked Leap fixture"
        );
        existing.flags.vminstall = true;
        return Ok(());
    }
    let epoch = match metadata.get_epoch() {
        Ok(epoch) => Some(epoch.to_string()),
        Err(rpm::Error::TagNotFound(_)) => None,
        Err(error) => return Err(error.into()),
    };
    inputs.dependencies.push(Dependency {
        name: name.into(),
        epoch,
        version: Some(metadata.get_version()?.into()),
        release: Some(metadata.get_release()?.into()),
        arch: Some(metadata.get_arch()?.into()),
        binary: Some(
            path.file_name()
                .and_then(|name| name.to_str())
                .context("invalid project RPM file name")?
                .into(),
        ),
        hdrmd5: None,
        origin: PublicOrigin {
            project: Some(PROJECT.into()),
            repository: Some("standard".into()),
            package: None,
            architecture: Some(ARCH.into()),
        },
        flags: InstallFlags {
            vminstall: true,
            ..InstallFlags::default()
        },
        object: InputObject {
            file,
            size_bytes,
            sha256,
        },
    });
    Ok(())
}

#[test]
#[ignore = "requires rootless Podman with cgroup v2, capped reflink roots and the locked Leap RPMs"]
fn local_podman_build_and_reenter() -> Result<()> {
    ensure!(
        !rustix::process::geteuid().is_root(),
        "run this fixture as the rootless Podman user"
    );
    let mounts = required_path("OBSR_LOCAL_PODMAN_ROOTS")?;
    let capacity = rustix::fs::statvfs(&mounts)?;
    let bytes = capacity
        .f_blocks
        .checked_mul(capacity.f_frsize)
        .context("Podman root capacity overflow")?;
    ensure!(
        bytes >= DISK,
        "Podman fixture needs at least 1 GiB of root capacity"
    );
    let budget = LocalBudget {
        disk_bytes: bytes,
        root_bytes: bytes,
        ..budget(false)
    };
    let runner = tempdir()?;
    let runner_path = runner.path().join("runner");
    fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner_path)?;
    let mapping = podman_unshare()
        .args(["cat", "/proc/self/uid_map", "/proc/self/gid_map"])
        .output()?;
    ensure!(
        mapping.status.success(),
        "could not read Podman UID/GID maps: {}",
        String::from_utf8_lossy(&mapping.stderr)
    );
    replay(
        ReplayBackend::Oci {
            launcher: Podman {
                runner: runner_path,
                image: IMAGE.into(),
            },
            profile: container_profile(&mapping.stdout),
        },
        budget,
        Root::directory(&mounts.join("baseline"))?,
        &mounts.join("working"),
        &mounts.join("pristine"),
    )
}

fn container_profile(mapping: &[u8]) -> LocalProfile {
    let mut fingerprint = Sha256::new();
    fingerprint.update(IMAGE);
    fingerprint.update([0]);
    fingerprint.update(ID_MAP);
    fingerprint.update([0]);
    fingerprint.update(mapping);
    LocalProfile::container(
        PROFILE.into(),
        BOOTSTRAP.into(),
        Sha256::digest(LOCK).into(),
        ARCH.into(),
        fingerprint.finalize().into(),
    )
}

#[test]
fn rejects_nonempty_install_target_without_modifying_it() -> Result<()> {
    let staging = tempdir()?;
    let root = tempdir()?;
    let existing = root.path().join("existing");
    fs::write(&existing, b"preserve this")?;
    let recipe = b"Name: patch\n";
    let mut file = tempfile::tempfile()?;
    file.write_all(recipe)?;
    let run = LocalRun::new(
        PublicInputs {
            local_id: LOCAL_ID.into(),
            project: PROJECT.into(),
            repository: "standard".into(),
            package: "patch".into(),
            flavor: None,
            architecture: ARCH.into(),
            recipe: "patch.spec".into(),
            config: None,
            sources: vec![Source {
                name: "patch.spec".into(),
                object: InputObject {
                    file,
                    size_bytes: u64::try_from(recipe.len())?,
                    sha256: Sha256::digest(recipe).into(),
                },
                md5: None,
            }],
            dependencies: Vec::new(),
            runscripts: None,
        },
        container_profile(ID_MAP.as_bytes()),
        budget(false),
    )?;
    let mut podman = Podman {
        runner: env!("CARGO_BIN_EXE_obsr-builder-runner").into(),
        image: IMAGE.into(),
    };
    let error = run
        .install(
            FreshRoot::directory(root.path()),
            Session {
                backend: Backend::Container(&mut podman),
                cancellation: &LocalCancellation::default(),
                events: &mut |_| {},
                staging: staging.path(),
            },
        )
        .expect_err("install must reject a caller's nonempty directory before launching Podman");
    ensure!(
        format!("{error:#}").contains("not empty"),
        "wrong install failure: {error:#}"
    );
    assert_eq!(
        fs::read(existing)?,
        b"preserve this",
        "rejected install touched existing data"
    );
    assert!(
        fs::read_dir(staging.path())?.next().is_none(),
        "rejected install leaked staged inputs"
    );
    Ok(())
}
