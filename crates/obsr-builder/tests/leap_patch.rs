// SPDX-License-Identifier: GPL-2.0-or-later
//! Real Leap replay; run only with a Linux x86_64 Docker host and cgroup v2.
//!
//! From the workspace root:
//! ```text
//! bash crates/obsr-builder/tests/fixtures/leap_patch/prepare.sh /tmp/obsr-leap-patch
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch \
//!   cargo test -p obsr-builder --test leap_patch -- --ignored --test-threads=1
//! ```
//! The lock records `sha256 name epoch version release arch`. The source row
//! is the signed Leap 16 GNU patch SRPM. The remaining rows are the clean
//! Leap 16 OSS zypper transaction for rpm-build, gcc, make, ed, patch, tar,
//! gzip, xz, diffutils, coreutils, findutils, grep, sed, gawk, and glibc-devel
//! (`--no-recommends --download-only`). Replay does not run a resolver.
//! The separate inspection lock supplies `getcap` for offline installation
//! verification; it is not part of the build transaction.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    borrow::Cow,
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
};

use anyhow::{Context, Result, anyhow, ensure};
use md5::Md5;
use obsr_proto::builder::{
    PROTOCOL_MAJOR, PROTOCOL_MINOR, decode_frame, encode_frame, frame_body_len,
    v1::{
        Blob, BootstrapList, BootstrapProfile, BuildInputs, BuildLimits, BuildOptions, BuildReport,
        BuildSpec, BuildTarget, BuildToolConfig, Cancel, CheckKind, CheckOutcome, CheckPolicy,
        CheckRule, CheckSeverity, Dependency, DependencyFlags, DependencyList, Envelope,
        ExecutionProfile, FileEntry, FileRole, InputOrigin, InputOriginKind, InstallOrderBasis,
        InstallPlan, IsolationClass, LocalIdentity, Manifest, Nevra, Outcome, Phase, RecipeFormat,
        Source, SourceList, Start, StaticBudget, StopReason, VerifiedAck, WindowAck,
        build_limits::Budget,
        build_spec::Identity,
        envelope::Body,
        tool_status::Status,
        window_ack::{LogStream, Stream},
    },
};
use prost::Message;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

const IMAGE: &str = "registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3";
const LOCK: &str = include_str!("fixtures/leap_patch/rpms.lock");
const INSPECTION_LOCK: &str = include_str!("fixtures/leap_patch/inspection-rpms.lock");
const ATTRIBUTE_RECIPE: &str = include_str!("fixtures/leap_patch/file-attributes.spec");
const ATTRIBUTE_PACKAGE: &str = "obsr-file-attributes";
const ATTRIBUTE_SPEC: &str = "file-attributes.spec";
const ARCH: &str = "x86_64";
const PROFILE: &str = "leap16-offline-fixture";
const BOOTSTRAP: &str = "leap16-rpm-v1";
const MEMORY: u64 = 3 * 1024 * 1024 * 1024;
const DISK: u64 = 1024 * 1024 * 1024;
const BUILDROOT: &str = "/buildroot:rw,exec,nosuid,nodev,size=1073741824,mode=0755";
const CANCEL_MARKER: &str = "obsr-fixture-ready-for-cancel";
const FAILURE_MARKER: &str = "obsr-fixture-exiting-with-42";
const DYNAMIC_REQUIREMENT: &str = "obsr-fixture-no-such-package";

#[derive(Copy, Clone)]
enum Variant {
    Official,
    Capacity,
    FileAttributes,
    InvalidFileOwner,
    RecipeFailure,
    DynamicRequirement,
    Cancel,
    Timeout,
}

impl Variant {
    fn recipe(self, input: &str) -> Cow<'_, str> {
        let variant = match self {
            Self::Official | Self::Capacity | Self::FileAttributes => return Cow::Borrowed(input),
            Self::InvalidFileOwner => {
                input.replace("%attr(0751,root,root)", "%attr(0751,root,obsrbuild)")
            }
            Self::RecipeFailure => input.replacen(
                "\n%build\n",
                &format!("\n%build\necho {FAILURE_MARKER}\nexit 42\n"),
                1,
            ),
            Self::DynamicRequirement => input.replacen(
                "\n%build\n",
                &format!("\n%generate_buildrequires\necho {DYNAMIC_REQUIREMENT}\n\n%build\n",),
                1,
            ),
            Self::Cancel | Self::Timeout => input.replacen(
                "\n%build\n",
                &format!("\n%build\necho {CANCEL_MARKER}\nsleep 180\n"),
                1,
            ),
        };
        Cow::Owned(variant)
    }
}

struct LockedRpm<'a> {
    sha256: &'a str,
    name: &'a str,
    epoch: &'a str,
    version: &'a str,
    release: &'a str,
    arch: &'a str,
}

impl<'a> LockedRpm<'a> {
    fn filename(&self, arch: &str) -> String {
        format!("{}-{}-{}.{arch}.rpm", self.name, self.version, self.release)
    }

    fn parse(row: &'a str) -> Result<Self> {
        let mut fields = row.split_ascii_whitespace();
        let [
            Some(sha256),
            Some(name),
            Some(epoch),
            Some(version),
            Some(release),
            Some(arch),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            return Err(anyhow!("malformed lock row: {row}"));
        };
        Ok(Self {
            sha256,
            name,
            epoch,
            version,
            release,
            arch,
        })
    }
}

fn fixture_cache() -> Result<PathBuf> {
    Ok(PathBuf::from(
        env::var_os("OBSR_LEAP_PATCH_FIXTURE")
            .context("run tests/fixtures/leap_patch/prepare.sh and set OBSR_LEAP_PATCH_FIXTURE")?,
    ))
}

struct Fixture {
    work: TempDir,
    store: File,
    runner: PathBuf,
    inputs: BuildInputs,
    recipe: String,
    binary: String,
    source_rpm: String,
}

impl Fixture {
    fn prepare() -> Result<Self> {
        Self::prepare_with_recipe(false)
    }

    fn prepare_with_recipe(attributes: bool) -> Result<Self> {
        let cache = fixture_cache()?;
        let work = tempdir()?;
        let runner = work.path().join("runner");
        fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner)?;
        let mut store = File::create(work.path().join("objects"))?;
        let mut inputs = BuildInputs {
            source_origin: Some(public_origin()),
            install: Some(InstallPlan {
                order_basis: InstallOrderBasis::PackageMetadata.into(),
                bootstrap_profile: Some(BootstrapProfile {
                    profile_id: BOOTSTRAP.into(),
                    sha256: Sha256::digest(LOCK).to_vec(),
                }),
                preinstall: Some(BootstrapList::default()),
                vminstall: Some(BootstrapList::default()),
                runscripts: Some(BootstrapList::default()),
            }),
            ..Default::default()
        };
        let mut deps = Vec::new();
        let mut source = None;
        for row in LOCK.lines() {
            let rpm = LockedRpm::parse(row)?;
            let filename = rpm.filename(rpm.arch);
            let path = cache.join(&filename);
            if rpm.arch == "src" {
                if attributes {
                    continue;
                }
                let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                ensure!(
                    hex::encode(Sha256::digest(&bytes)) == rpm.sha256,
                    "bad digest for {filename}"
                );
                fs::write(work.path().join(&filename), bytes)?;
                ensure!(
                    source.replace(rpm).is_none(),
                    "unexpected second source RPM"
                );
                continue;
            }
            let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
            let blob = append_object(&mut store, &inputs.objects, file)?;
            ensure!(
                hex::encode(&blob.sha256) == rpm.sha256,
                "bad digest for {filename}"
            );
            deps.push(Dependency {
                object_id: blob.id,
                nevra: Some(Nevra {
                    name: rpm.name.into(),
                    epoch: (rpm.epoch != "-").then(|| rpm.epoch.into()),
                    version: Some(rpm.version.into()),
                    release: Some(rpm.release.into()),
                    arch: Some(rpm.arch.into()),
                }),
                binary: Some(filename),
                origin: Some(public_origin()),
                flags: Some(DependencyFlags::default()),
                ..Default::default()
            });
            inputs.objects.push(blob);
        }
        inputs.dependencies = Some(DependencyList { entries: deps });
        if attributes {
            inputs.sources = Some(SourceList::default());
            return Ok(Self {
                work,
                runner,
                store,
                inputs,
                recipe: ATTRIBUTE_RECIPE.into(),
                binary: format!("{ATTRIBUTE_PACKAGE}-1-1.{ARCH}.rpm"),
                source_rpm: format!("{ATTRIBUTE_PACKAGE}-1-1.src.rpm"),
            });
        }
        let source = source.context("no source RPM in lock")?;
        let source_rpm = source.filename("src");
        let binary = source.filename(ARCH);
        let source_path = work.path().join(&source_rpm);
        let source_dir = work.path().join("source");
        fs::create_dir(&source_dir)?;
        extract_srpm(&source_path, &source_dir)?;
        let mut entries = Vec::new();
        let mut source_paths = fs::read_dir(&source_dir)?.collect::<io::Result<Vec<_>>>()?;
        source_paths.sort_unstable_by_key(fs::DirEntry::file_name);
        for entry in source_paths {
            ensure!(
                entry.file_type()?.is_file(),
                "non-file extracted from signed SRPM"
            );
            let name = entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow!("{name:?}"))?;
            if name != "patch.spec" {
                let blob = append_object(&mut store, &inputs.objects, File::open(entry.path())?)?;
                entries.push(Source {
                    object_id: blob.id,
                    name,
                    ..Default::default()
                });
                inputs.objects.push(blob);
            }
        }
        inputs.sources = Some(SourceList { entries });
        let recipe = fs::read_to_string(source_dir.join("patch.spec"))?;
        ensure!(
            recipe.matches("\n%build\n").count() == 1,
            "cannot construct recipe variants"
        );
        Ok(Self {
            work,
            runner,
            store,
            inputs,
            recipe,
            binary,
            source_rpm,
        })
    }

    fn spec(&mut self, variant: Variant, run_id: &str) -> Result<BuildSpec> {
        let mut inputs = self.inputs.clone();
        let (package, recipe_name) =
            if matches!(variant, Variant::FileAttributes | Variant::InvalidFileOwner) {
                (ATTRIBUTE_PACKAGE, ATTRIBUTE_SPEC)
            } else {
                ("patch", "patch.spec")
            };
        if matches!(variant, Variant::Official) {
            // Leap's filesystem RPM exercises native payload bootstrap,
            // including merged-/usr links, and an early Lua scriptlet.
            let filesystem = inputs
                .dependencies
                .as_ref()
                .and_then(|list| {
                    list.entries.iter().find(|dep| {
                        dep.nevra
                            .as_ref()
                            .is_some_and(|nevra| nevra.name == "filesystem")
                    })
                })
                .context("Leap filesystem bootstrap package is missing")?
                .object_id;
            let install = inputs.install.as_mut().context("missing install plan")?;
            install.preinstall = Some(BootstrapList {
                object_ids: vec![filesystem],
            });
            install.runscripts = Some(BootstrapList {
                object_ids: vec![filesystem],
            });
        }
        let recipe = variant.recipe(&self.recipe);
        // Only the recipe at the end of the object disk changes between runs.
        let blob = append_object(&mut self.store, &inputs.objects, recipe.as_bytes())?;
        self.store.set_len(blob.disk_offset + blob.size_bytes)?;
        inputs
            .sources
            .as_mut()
            .context("missing source list")?
            .entries
            .push(Source {
                object_id: blob.id,
                name: recipe_name.into(),
                origin: (!matches!(variant, Variant::Official | Variant::Capacity)).then(|| {
                    InputOrigin {
                        kind: InputOriginKind::Local.into(),
                        ..Default::default()
                    }
                }),
                ..Default::default()
            });
        inputs.objects.push(blob);
        Ok(BuildSpec {
            run_id: run_id.into(),
            identity: Some(Identity::Local(LocalIdentity {
                local_id: run_id.into(),
            })),
            target: Some(BuildTarget {
                project: "openSUSE:Leap:16.0".into(),
                repository: "standard".into(),
                package: package.into(),
                flavor: None,
            }),
            build_arch: ARCH.into(),
            target_arch: ARCH.into(),
            format: RecipeFormat::Rpm.into(),
            recipe: recipe_name.into(),
            inputs: Some(inputs),
            options: Some(BuildOptions {
                buildtime: Some(1_735_689_600),
                tools: Some(BuildToolConfig {
                    max_jobs: Some(2),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            checks: Some(CheckPolicy {
                recipe_checks: Some(true),
                post_checks: vec![CheckRule {
                    kind: CheckKind::FileValidation.into(),
                    severity: CheckSeverity::Fatal.into(),
                }],
            }),
            profile: Some(ExecutionProfile {
                profile_id: PROFILE.into(),
                isolation: IsolationClass::Container.into(),
            }),
            limits: Some(BuildLimits {
                budget: Some(Budget::StaticBudget(StaticBudget {
                    memory_bytes: if matches!(variant, Variant::Capacity) {
                        MEMORY - 1024 * 1024
                    } else {
                        MEMORY
                    },
                    disk_bytes: DISK,
                    jobs: 2,
                    cpu_limit_millis: 2_000,
                })),
                wall_timeout_ms: 240_000,
                log_idle_timeout_ms: if matches!(variant, Variant::Timeout) {
                    20_000
                } else {
                    90_000
                },
                max_log_bytes: 8 * 1024 * 1024,
                max_output_bytes: 32 * 1024 * 1024,
                max_output_files: 32,
                handshake_timeout_ms: 15_000,
                heartbeat_timeout_ms: 30_000,
            }),
            required_features: Vec::new(),
        })
    }
}

fn append_object(store: &mut File, objects: &[Blob], input: impl Read) -> Result<Blob> {
    let end = objects
        .last()
        .map_or(0, |blob| blob.disk_offset + blob.size_bytes);
    store.seek(SeekFrom::Start(end))?;
    let mut sha256 = Sha256::new();
    let size_bytes = io::copy(
        &mut BufReader::new(input),
        &mut Tee {
            store,
            hash: &mut sha256,
        },
    )?;
    Ok(Blob {
        id: objects.last().map_or(1, |blob| blob.id + 1),
        disk_offset: end,
        size_bytes,
        sha256: sha256.finalize().to_vec(),
    })
}

struct Tee<'a> {
    store: &'a mut File,
    hash: &'a mut Sha256,
}

impl Write for Tee<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.store.write_all(data)?;
        self.hash.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.store.flush()
    }
}

fn public_origin() -> InputOrigin {
    InputOrigin {
        kind: InputOriginKind::PublicObs.into(),
        project: Some("openSUSE:Leap:16.0".into()),
        repository: Some("standard".into()),
        repository_arch: Some(ARCH.into()),
        ..Default::default()
    }
}

fn extract_srpm(rpm: &Path, destination: &Path) -> Result<()> {
    let mut extract = Command::new("rpm2cpio")
        .arg(rpm)
        .stdout(Stdio::piped())
        .spawn()?;
    let status = Command::new("cpio")
        .args([
            "--extract",
            "--make-directories",
            "--quiet",
            "--no-absolute-filenames",
        ])
        .stdin(extract.stdout.take().context("rpm2cpio stdout")?)
        .current_dir(destination)
        .status()?;
    ensure!(
        extract.wait()?.success() && status.success(),
        "could not extract locked SRPM"
    );
    Ok(())
}

fn docker() -> Command {
    let mut docker = Command::new("docker");
    docker.args([
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--cgroupns=private",
        "--pids-limit=256",
        "--memory=3g",
        "--memory-swap=3g",
        "--cpus=2",
        "--security-opt=no-new-privileges",
    ]);
    docker
}

fn mount_readonly(command: &mut Command, source: &Path, target: &str) -> Result<()> {
    let source = source.to_str().context("non-UTF-8 test path")?;
    ensure!(
        !source.contains(':'),
        "unsupported Docker bind path {source}"
    );
    command.args(["--volume", &format!("{source}:{target}:ro,Z")]);
    Ok(())
}

fn send(pipe: &mut impl Write, run_id: &str, seq: u64, body: Body) -> Result<()> {
    let mut frame = Vec::new();
    encode_frame(
        &Envelope {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            run_id: run_id.into(),
            seq,
            body: Some(body),
        },
        &mut frame,
    )?;
    pipe.write_all(&frame)?;
    pipe.flush()?;
    Ok(())
}

fn receive(pipe: &mut impl Read, frame: &mut Vec<u8>) -> Result<Envelope> {
    let mut prefix = [0; 4];
    pipe.read_exact(&mut prefix)?;
    frame.resize(4 + frame_body_len(&prefix)?, 0);
    frame[..4].copy_from_slice(&prefix);
    pipe.read_exact(&mut frame[4..])?;
    let (envelope, _) = decode_frame(frame)?;
    Ok(envelope)
}

struct StagedFile {
    entry: FileEntry,
    file: File,
    sha256: Sha256,
    md5: Md5,
    size: u64,
}

impl StagedFile {
    fn open(output: &Path, entry: FileEntry) -> Result<Self> {
        let path = Path::new(&entry.relative_name);
        ensure!(
            !path.as_os_str().is_empty()
                && path.components().all(|c| matches!(c, Component::Normal(_))),
            "invalid artifact path {path:?}"
        );
        let path = output.join(path);
        fs::create_dir_all(path.parent().context("output parent")?)?;
        let file = File::create_new(path)?;
        Ok(Self {
            entry,
            file,
            sha256: Sha256::new(),
            md5: Md5::new(),
            size: 0,
        })
    }

    fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.size == offset && (bytes.len() as u64) <= self.entry.size_bytes - self.size,
            "unexpected file range for {}",
            self.entry.relative_name
        );
        self.file.write_all(bytes)?;
        self.sha256.update(bytes);
        self.md5.update(bytes);
        self.size += bytes.len() as u64;
        Ok(())
    }

    fn complete(&self) -> bool {
        self.size == self.entry.size_bytes
    }

    fn verify(&self) -> Result<()> {
        ensure!(
            self.complete()
                && self.sha256.clone().finalize()[..] == self.entry.sha256
                && self.md5.clone().finalize()[..] == self.entry.md5,
            "invalid artifact {}",
            self.entry.relative_name
        );
        Ok(())
    }
}

struct ContainerGuard {
    name: String,
    child: Child,
    exited: bool,
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        if !self.exited {
            let _ = Command::new("docker")
                .args(["rm", "--force", &self.name])
                .output();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct Run {
    report: BuildReport,
    output: TempDir,
    log: Vec<u8>,
    stopped: Option<StopReason>,
}

fn run(fixture: &mut Fixture, variant: Variant) -> Result<Run> {
    let output = tempdir()?;
    let suffix = output
        .path()
        .file_name()
        .context("temporary directory name")?
        .to_string_lossy();
    let run_id = format!("obsr-leap-{}", suffix.trim_start_matches('.'));
    let spec = fixture.spec(variant, &run_id)?;
    let max_log_bytes = spec
        .limits
        .as_ref()
        .context("missing fixture limits")?
        .max_log_bytes;
    let spec = spec.encode_to_vec();
    let spec_sha256 = Sha256::digest(&spec).to_vec();
    let mut docker = docker();
    docker.args([
        "--interactive",
        "--name",
        &run_id,
        "--hostname=obsr-leap-fixture",
        "--read-only",
        "--tmpfs",
        BUILDROOT,
        "--tmpfs",
        "/tmp:ro,nodev,nosuid,noexec,size=4096",
        "--cap-drop=ALL",
    ]);
    // The fixed launcher needs the last two caps only to mount private proc
    // and then remove both caps from the runner's bounding set.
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
        docker.args(["--cap-add", cap]);
    }
    for device in ["null", "zero", "random", "urandom", "tty"] {
        docker.args([
            "--mount",
            &format!("type=bind,src=/dev/{device},dst=/buildroot/dev/{device},readonly"),
        ]);
    }
    mount_readonly(&mut docker, &fixture.runner, "/obsr-builder-runner")?;
    mount_readonly(
        &mut docker,
        &fixture.work.path().join("objects"),
        "/objects",
    )?;
    let child = docker
        .args([
            "--entrypoint",
            "/usr/bin/sh",
            IMAGE,
            "-ec",
            r#"mkdir -p /buildroot/proc /buildroot/run /buildroot/dev/pts /buildroot/dev/shm
               mount -t proc -o ro,nosuid,nodev,noexec proc /buildroot/proc
               mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,nosuid,noexec devpts /buildroot/dev/pts
               ln -s pts/ptmx /buildroot/dev/ptmx
               mount -t tmpfs -o size=16m,mode=1777,nosuid,nodev,noexec tmpfs /buildroot/dev/shm
               mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev,noexec tmpfs /buildroot/run
               exec /usr/bin/setpriv --bounding-set=-sys_admin,-setpcap /obsr-builder-runner "$@""#,
            "launcher",
            PROFILE,
            BOOTSTRAP,
            &hex::encode(Sha256::digest(LOCK)),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut container = ContainerGuard {
        name: run_id.clone(),
        child,
        exited: false,
    };
    let mut writer = container.child.stdin.take().context("runner stdin")?;
    let mut reader = BufReader::new(container.child.stdout.take().context("runner stdout")?);
    send(
        &mut writer,
        &run_id,
        1,
        Body::Start(Start {
            spec,
            spec_sha256: spec_sha256.clone(),
        }),
    )?;
    if !matches!(variant, Variant::Capacity) {
        send(
            &mut writer,
            &run_id,
            2,
            Body::WindowAck(WindowAck {
                next_offset: 0,
                window_bytes: max_log_bytes,
                stream: Some(Stream::Log(LogStream {})),
            }),
        )?;
    }
    let mut host_seq = 3;
    let mut log = Vec::new();
    let mut manifest: Option<(u64, Manifest)> = None;
    let mut files = BTreeMap::new();
    let mut frame = Vec::new();
    let mut cursors = [1; 3];
    let mut accepted = false;
    let mut stopped = None;
    let mut canceled = false;
    let mut acknowledged = false;
    let report = loop {
        let event = receive(&mut reader, &mut frame).with_context(|| {
            format!(
                "read runner event for {run_id}; build log tail:\n{}",
                log_tail(&log)
            )
        })?;
        ensure!(event.run_id == run_id, "unexpected run ID");
        let body = event.body.context("missing runner event body")?;
        let stream = match body {
            Body::Log(_) => 1,
            Body::File(_) => 2,
            _ => 0,
        };
        ensure!(
            event.seq == cursors[stream],
            "event stream {stream} jumped at {}",
            event.seq
        );
        cursors[stream] += 1;
        match body {
            Body::Accepted(ack) => {
                ensure!(
                    !accepted && ack.spec_sha256 == spec_sha256,
                    "incorrect runner acceptance"
                );
                accepted = true;
            }
            Body::Log(chunk) => {
                ensure!(chunk.offset == log.len() as u64, "log offset mismatch");
                let lookback = log.len().saturating_sub(CANCEL_MARKER.len() + 1);
                log.extend_from_slice(&chunk.data);
                if matches!(variant, Variant::Cancel)
                    && !canceled
                    && has_log_line(&log[lookback..], CANCEL_MARKER)
                {
                    send(
                        &mut writer,
                        &run_id,
                        host_seq,
                        Body::Cancel(Cancel {
                            reason: StopReason::Canceled.into(),
                        }),
                    )?;
                    host_seq += 1;
                    canceled = true;
                }
            }
            Body::Manifest(value) => {
                ensure!(
                    accepted && manifest.is_none() && !value.files.is_empty(),
                    "invalid manifest"
                );
                for entry in &value.files {
                    let staged = StagedFile::open(output.path(), entry.clone())?;
                    ensure!(
                        files.insert(entry.id, staged).is_none(),
                        "duplicate file ID {}",
                        entry.id
                    );
                    send(
                        &mut writer,
                        &run_id,
                        host_seq,
                        Body::WindowAck(WindowAck {
                            next_offset: 0,
                            window_bytes: entry.size_bytes,
                            stream: Some(Stream::FileId(entry.id)),
                        }),
                    )?;
                    host_seq += 1;
                }
                manifest = Some((event.seq, value));
            }
            Body::File(chunk) => {
                files
                    .get_mut(&chunk.id)
                    .context("undeclared file")?
                    .append(chunk.offset, &chunk.data)?;
            }
            Body::Stopping(value) => stopped = Some(StopReason::try_from(value.reason)?),
            Body::Finished(value) => break value.report.context("missing final report")?,
            Body::PhaseStarted(value) => eprintln!("{run_id}: {:?}", value.phase()),
            Body::PhaseEnded(_) | Body::Sample(_) | Body::Heartbeat(_) => {}
            other => return Err(anyhow!("unexpected runner event {other:?}")),
        }
        if let Some((seq, _)) = &manifest
            && !acknowledged
            && files.values().all(StagedFile::complete)
        {
            for staged in files.values() {
                staged.verify()?;
            }
            send(
                &mut writer,
                &run_id,
                host_seq,
                Body::VerifiedAck(VerifiedAck { manifest_seq: *seq }),
            )?;
            host_seq += 1;
            acknowledged = true;
        }
    };
    drop(writer);
    let status = container.child.wait()?;
    container.exited = true;
    ensure!(
        status.success(),
        "Docker exited with {status}:\n{}",
        log_tail(&log)
    );
    ensure!(accepted, "runner never accepted the build");
    if report.outcome == i32::from(Outcome::Success) {
        ensure!(
            acknowledged && report.manifest == manifest.map(|(_, m)| m),
            "success did not commit the verified manifest"
        );
    } else {
        ensure!(
            manifest.is_none() && report.manifest.is_none(),
            "failed run exported artifacts"
        );
    }
    Ok(Run {
        report,
        output,
        log,
        stopped,
    })
}

fn log_tail(log: &[u8]) -> String {
    String::from_utf8_lossy(&log[log.len().saturating_sub(8192)..]).into_owned()
}

fn has_log_line(log: &[u8], line: &str) -> bool {
    log.windows(line.len() + 2).any(|window| {
        window[0] == b'\n'
            && &window[1..=line.len()] == line.as_bytes()
            && window[line.len() + 1] == b'\n'
    })
}

fn expect_outcome(run: &Run, expected: Outcome) -> Result<()> {
    ensure!(
        run.report.outcome == i32::from(expected),
        "expected {expected:?}, got {:?}\n{}",
        run.report,
        log_tail(&run.log)
    );
    Ok(())
}

fn artifact(run: &Run, filename: &str, role: FileRole) -> Result<PathBuf> {
    let entry = run
        .report
        .manifest
        .as_ref()
        .context("missing verified manifest")?
        .files
        .iter()
        .find(|entry| {
            Path::new(&entry.relative_name)
                .file_name()
                .is_some_and(|name| name == filename)
        })
        .with_context(|| format!("missing artifact {filename}"))?;
    ensure!(
        entry.role == i32::from(role) && entry.size_bytes > 0,
        "invalid artifact entry: {entry:?}"
    );
    Ok(run.output.path().join(&entry.relative_name))
}

fn install_and_apply(package: &Path) -> Result<()> {
    let input = tempdir()?;
    fs::write(
        input.path().join("hello.txt"),
        include_bytes!("fixtures/leap_patch/hello.txt"),
    )?;
    fs::write(
        input.path().join("hello.patch"),
        include_bytes!("fixtures/leap_patch/hello.patch"),
    )?;
    let mut container = docker();
    mount_readonly(&mut container, package, "/result.rpm")?;
    mount_readonly(&mut container, input.path(), "/input")?;
    let result = container
        .args([
            "--tmpfs",
            "/work:rw,nosuid,nodev,noexec,size=1048576",
            "--entrypoint",
            "/usr/bin/sh",
            IMAGE,
            "-ec",
            "rpm -U /result.rpm >&2
         rpm -V patch >&2
         test \"$(stat -c '%a:%U:%G' /usr/bin/patch)\" = '755:root:root'
         cd /work
         cp /input/hello.txt .
         /usr/bin/patch --batch -p1 < /input/hello.patch >&2
         cat hello.txt",
        ])
        .output()?;
    ensure!(
        result.status.success(),
        "offline installation or patch application failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    ensure!(
        result.stdout == b"Hello from the rebuilt Leap RPM!\n",
        "installed patch produced incorrect content: {:?}",
        String::from_utf8_lossy(&result.stdout)
    );
    Ok(())
}

fn verify_file_attributes(main: &Path, helper: &Path) -> Result<()> {
    let tool = LockedRpm::parse(INSPECTION_LOCK.trim_end())?;
    let tool_path = fixture_cache()?.join(tool.filename(tool.arch));
    let bytes = fs::read(&tool_path).with_context(|| format!("read {}", tool_path.display()))?;
    ensure!(
        hex::encode(Sha256::digest(&bytes)) == tool.sha256,
        "incorrect getcap RPM digest"
    );
    let mut container = docker();
    mount_readonly(&mut container, main, "/main.rpm")?;
    mount_readonly(&mut container, helper, "/helper.rpm")?;
    mount_readonly(&mut container, &tool_path, "/inspection.rpm")?;
    let result = container
        .args([
            "--entrypoint",
            "/usr/bin/sh",
            IMAGE,
            "-exc",
            r#"export LC_ALL=C
               format='[%{FILENAMES}:%{FILEMODES:octal}:%{FILEUSERNAME}:%{FILEGROUPNAME}:%{FILECAPS}\n]'
               test "$(rpm -qp --qf "$format" /main.rpm)" = \
                   '/usr/share/obsr-file-attributes-note:100640:root:root:(none)'
               test "$(rpm -qp --qf "$format" /helper.rpm)" = \
                   '/usr/bin/obsr-file-attributes-helper:100751:root:root:cap_net_bind_service=ep'
               rpm -U /inspection.rpm /main.rpm /helper.rpm
               rpm -V obsr-file-attributes obsr-file-attributes-helper
               note=/usr/share/obsr-file-attributes-note
               helper=/usr/bin/obsr-file-attributes-helper
               test "$(stat -c '%a:%U:%G' "$note")" = '640:root:root'
               test "$(stat -c '%a:%U:%G' "$helper")" = '751:root:root'
               test -z "$(/usr/sbin/getcap "$note")"
               test "$(/usr/sbin/getcap "$helper")" = "$helper cap_net_bind_service=ep""#,
        ])
        .output()?;
    ensure!(
        result.status.success(),
        "offline RPM attribute verification failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_file_attributes() -> Result<()> {
    let mut fixture = Fixture::prepare_with_recipe(true)?;
    let built = run(&mut fixture, Variant::FileAttributes)?;
    expect_outcome(&built, Outcome::Success)?;
    ensure!(
        built.report.checks.iter().any(|check| {
            check.name == "file_validation" && check.outcome == i32::from(CheckOutcome::Passed)
        }),
        "runner did not pass file validation: {:?}",
        built.report.checks
    );
    artifact(&built, &fixture.source_rpm, FileRole::SourcePackage)?;
    verify_file_attributes(
        &artifact(&built, &fixture.binary, FileRole::MainPackage)?,
        &artifact(
            &built,
            &format!("{ATTRIBUTE_PACKAGE}-helper-1-1.{ARCH}.rpm"),
            FileRole::Package,
        )?,
    )?;

    let invalid = run(&mut fixture, Variant::InvalidFileOwner)?;
    expect_outcome(&invalid, Outcome::RecipeFailure)?;
    ensure!(
        invalid.report.failure_stage == Some(Phase::Check.into())
            && invalid.report.checks.iter().any(|check| {
                check.name == "file_validation" && check.outcome == i32::from(CheckOutcome::Failed)
            })
            && String::from_utf8_lossy(&invalid.log)
                .contains("build user or group owns RPM file obsr-file-attributes-helper"),
        "subpackage with the build group was not rejected by the fatal file check:\n{}",
        log_tail(&invalid.log)
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_replay() -> Result<()> {
    let mut fixture = Fixture::prepare()?;
    let first = run(&mut fixture, Variant::Official)?;
    expect_outcome(&first, Outcome::Success)?;
    let second = run(&mut fixture, Variant::Official)?;
    expect_outcome(&second, Outcome::Success)?;
    for run in [&first, &second] {
        artifact(run, &fixture.source_rpm, FileRole::SourcePackage)?;
        let manifest = run
            .report
            .manifest
            .as_ref()
            .context("missing RPM manifest")?;
        ensure!(
            manifest.files.iter().any(|entry| {
                entry.role == i32::from(FileRole::Package)
                    && entry.relative_name.starts_with("patch-debuginfo-")
            }),
            "missing GNU patch debuginfo subpackage"
        );
        ensure!(
            has_log_line(&run.log, "# TOTAL: 45") && has_log_line(&run.log, "# FAIL:  0"),
            "the pinned GNU patch test suite did not run successfully:\n{}",
            log_tail(&run.log)
        );
        ensure!(
            run.report
                .checks
                .iter()
                .any(|check| check.name == "file_validation"
                    && check.outcome == i32::from(CheckOutcome::Passed)),
            "runner did not pass output validation: {:?}",
            run.report.checks
        );
        install_and_apply(&artifact(run, &fixture.binary, FileRole::MainPackage)?)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_failure_dynamic_requirements_and_cancel() -> Result<()> {
    let mut fixture = Fixture::prepare()?;
    let failed = run(&mut fixture, Variant::RecipeFailure)?;
    expect_outcome(&failed, Outcome::RecipeFailure)?;
    ensure!(
        has_log_line(&failed.log, FAILURE_MARKER),
        "recipe did not reach the deliberate failure:\n{}",
        log_tail(&failed.log)
    );
    ensure!(
        failed.report.failure_stage == Some(Phase::Build.into()),
        "unexpected recipe failure phase"
    );
    ensure!(
        failed
            .report
            .tool_status
            .and_then(|status| status.status)
            .is_some_and(|status| matches!(status, Status::ExitCode(code) if code != 0)),
        "missing failing tool exit"
    );
    let dynamic = run(&mut fixture, Variant::DynamicRequirement)?;
    expect_outcome(&dynamic, Outcome::RecipeFailure)?;
    ensure!(
        dynamic.report.failure_stage == Some(Phase::Build.into()),
        "unexpected dynamic BuildRequires phase"
    );
    ensure!(
        dynamic.report.tool_status.and_then(|status| status.status) == Some(Status::ExitCode(11)),
        "missing native dynamic BuildRequires exit"
    );
    ensure!(
        dynamic.report.unmet_dynamic_requirements == [DYNAMIC_REQUIREMENT],
        "unexpected dynamic requirements: {:?}",
        dynamic.report.unmet_dynamic_requirements
    );
    let canceled = run(&mut fixture, Variant::Cancel)?;
    expect_outcome(&canceled, Outcome::Canceled)?;
    ensure!(
        canceled.stopped == Some(StopReason::Canceled),
        "canceled runner did not report Stopping"
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_capacity_and_timeout() -> Result<()> {
    let mut fixture = Fixture::prepare()?;
    let capacity = run(&mut fixture, Variant::Capacity)?;
    expect_outcome(&capacity, Outcome::Capacity)?;
    ensure!(
        capacity.report.failure_stage.is_none() && capacity.log.is_empty(),
        "a run with an incompatible memory ceiling entered a build phase"
    );
    let timed_out = run(&mut fixture, Variant::Timeout)?;
    expect_outcome(&timed_out, Outcome::Timeout)?;
    ensure!(
        timed_out.stopped == Some(StopReason::Timeout)
            && timed_out.report.failure_stage == Some(Phase::Build.into())
            && has_log_line(&timed_out.log, CANCEL_MARKER),
        "timeout did not stop the silent recipe script:\n{}",
        log_tail(&timed_out.log)
    );
    Ok(())
}
