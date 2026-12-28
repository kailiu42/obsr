// SPDX-License-Identifier: GPL-2.0-or-later
//! Real Leap replay; run only with a Linux x86_64 Docker host and cgroup v2.
//!
//! From the workspace root:
//! ```text
//! bash crates/obsr-builder/tests/fixtures/leap_patch/prepare.sh /tmp/obsr-leap-patch
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch \
//!   cargo test -p obsr-builder --test leap_patch -- --ignored --test-threads=1 --skip buildtime
//! ```
//! The lock records `sha256 name epoch version release arch`. The source row
//! is the signed Leap 16 GNU patch SRPM. The remaining rows are the clean
//! Leap 16 OSS zypper transaction for rpm-build, gcc, make, ed, patch, tar,
//! gzip, xz, diffutils, coreutils, findutils, grep, sed, gawk, and glibc-devel
//! (`--no-recommends --download-only`). Replay does not run a resolver.
//! The separate inspection lock supplies `getcap` for offline installation
//! verification; it is not part of the build transaction.
//!
//! Both build-time replays need the separate fixture below and host RPM tools
//! (`rpm`, `rpm2cpio`), GNU tar/cpio, gzip, xz and zstd. The preparation
//! script uses the same locally available pinned Leap 16 Docker image as the
//! base fixture preparation.
//! ```text
//! bash crates/obsr-builder/tests/fixtures/buildtime/prepare.sh /tmp/obsr-buildtime
//! ```
//!
//! The offline builder replay requires both prepared fixtures, Docker and
//! cgroup v2:
//! ```text
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch \
//! OBSR_BUILDTIME_FIXTURE=/tmp/obsr-buildtime \
//!   cargo test -p obsr-builder --test leap_patch buildtime_services_offline_replay -- --ignored --exact
//! ```
//!
//! The obs-build preflight replay needs only the build-time fixture. It
//! requires the pinned OBS backend Docker image and host bubblewrap (`bwrap`)
//! with namespace support and `rpmbuild`:
//! ```text
//! docker pull registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/backend@sha256:5402041cd9d6d9c086de29dacc2736302d75bbb837263bce93988cfbc073c7b7
//! OBSR_BUILDTIME_FIXTURE=/tmp/obsr-buildtime \
//!   cargo test -p obsr-builder --test leap_patch buildtime_obs_build_preflight_replay -- --ignored --exact
//! ```

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "fixtures/buildtime/support.rs"]
mod buildtime;
#[path = "fixtures/leap_patch/support.rs"]
mod fixture;

use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
};

use anyhow::{Context, Result, anyhow, ensure};
use fixture::{
    ARCH, ATTRIBUTE_PACKAGE, BOOTSTRAP, Fixture, IMAGE, LOCK, docker, has_log_line,
    install_and_apply, log_tail, mount_readonly, verify_file_attributes,
};
use md5::Md5;
use obsr_proto::builder::{
    PROTOCOL_MAJOR, PROTOCOL_MINOR, decode_frame, encode_frame, frame_body_len,
    v1::{
        BuildReport, Cancel, CheckOutcome, Envelope, ExecutionProfile, FileEntry, FileRole,
        IsolationClass, Manifest, Outcome, Phase, Start, StopReason, VerifiedAck, WindowAck,
        build_limits::Budget,
        envelope::Body,
        tool_status::Status,
        window_ack::{LogStream, Stream},
    },
};
use prost::Message;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

const PROFILE: &str = "leap16-offline-fixture";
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
    Buildtime(buildtime::Case, buildtime::Tools),
}

impl Variant {
    fn recipe(self, input: &str) -> Cow<'_, str> {
        let variant = match self {
            Self::Official | Self::Capacity | Self::FileAttributes | Self::Buildtime(..) => {
                return Cow::Borrowed(input);
            }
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
    let profile = ExecutionProfile {
        profile_id: PROFILE.into(),
        isolation: IsolationClass::Container.into(),
    };
    let mut spec = match variant {
        Variant::Buildtime(case, tools) => case.spec(fixture, &run_id, profile, tools)?,
        _ => fixture.spec(
            &run_id,
            profile,
            matches!(variant, Variant::Official),
            |recipe| variant.recipe(recipe),
        )?,
    };
    let limits = spec.limits.as_mut().context("missing fixture limits")?;
    match variant {
        Variant::Capacity => {
            let Some(Budget::StaticBudget(budget)) = &mut limits.budget else {
                anyhow::bail!("missing fixture static budget");
            };
            budget.memory_bytes -= 1024 * 1024;
        }
        Variant::Timeout => limits.log_idle_timeout_ms = 20_000,
        _ => {}
    }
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
    let runner = fixture.work.path().join("runner");
    if !runner.exists() {
        fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner)?;
    }
    mount_readonly(&mut docker, &runner, "/obsr-builder-runner")?;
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

#[test]
#[ignore = "requires the prepared build-time fixtures, Docker and bubblewrap"]
fn buildtime_obs_build_preflight_replay() -> Result<()> {
    use obsr_builder::runtime::prepare_obs_build_services;

    let cache = PathBuf::from(
        std::env::var_os("OBSR_BUILDTIME_FIXTURE").context("set OBSR_BUILDTIME_FIXTURE")?,
    );
    let replay = tempdir()?;
    for entry in fs::read_dir(&cache)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b"obs-service-")
            && name.as_encoded_bytes().ends_with(b".rpm")
        {
            fs::copy(entry.path(), replay.path().join(name))?;
        }
    }
    for compression in ["zst", "xz", "gz"] {
        let sources = replay.path().join(compression);
        fs::create_dir(&sources)?;
        for name in [
            "_service",
            "fixture.obsinfo",
            "fixture-1.2.obscpio",
            "fixture.spec",
        ] {
            fs::copy(cache.join(compression).join(name), sources.join(name))?;
        }
        prepare_obs_build_services(&sources, 1024 * 1024, || true)?;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/buildtime/replay.sh");
    let status = Command::new("bash")
        .arg(script)
        .arg(replay.path())
        .status()?;
    ensure!(
        status.success(),
        "obs-build service hook replay failed: {status}"
    );
    Ok(())
}

#[test]
#[ignore = "requires the pinned Leap and build-time service fixtures, Docker, and cgroup v2"]
fn buildtime_services_offline_replay() -> Result<()> {
    let mut fixture = Fixture::prepare(true)?;
    buildtime::verify_replay(|case| {
        let built = run(
            &mut fixture,
            Variant::Buildtime(case, buildtime::Tools::Installed),
        )?;
        expect_outcome(&built, Outcome::Success)?;
        case.verify(
            &artifact(&built, buildtime::BINARY, FileRole::MainPackage)?,
            &artifact(&built, buildtime::SOURCE_RPM, FileRole::SourcePackage)?,
        )
    })?;

    let missing = run(
        &mut fixture,
        Variant::Buildtime(buildtime::Case::Zstd, buildtime::Tools::Absent),
    )?;
    expect_outcome(&missing, Outcome::InfrastructureFailure)?;
    ensure!(
        missing.report.failure_stage == Some(Phase::Build.into())
            && log_tail(&missing.log).contains(buildtime::MISSING_TAR),
        "expected missing tar service in the build phase:\n{}",
        log_tail(&missing.log)
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_file_attributes() -> Result<()> {
    let mut fixture = Fixture::prepare(true)?;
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
    let mut fixture = Fixture::prepare(false)?;
    let first = run(&mut fixture, Variant::Official)?;
    expect_outcome(&first, Outcome::Success)?;
    let second = run(&mut fixture, Variant::Official)?;
    expect_outcome(&second, Outcome::Success)?;
    for run in [&first, &second] {
        let source = artifact(run, &fixture.source_rpm, FileRole::SourcePackage)?;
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
        install_and_apply(
            &artifact(run, &fixture.binary, FileRole::MainPackage)?,
            &source,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires explicit Leap RPM fixture setup, Docker, and cgroup v2"]
fn leap_patch_offline_failure_dynamic_requirements_and_cancel() -> Result<()> {
    let mut fixture = Fixture::prepare(false)?;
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
    let mut fixture = Fixture::prepare(false)?;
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
