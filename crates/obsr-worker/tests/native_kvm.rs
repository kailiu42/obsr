// SPDX-License-Identifier: GPL-2.0-or-later
//! Real native QEMU/vsock acceptance on Linux x86_64; no emulation fallback.
//!
//! Set `OBSR_TEST_BOOT_RPM` to a test project RPM built as
//! `kernel-obs-build-1-1.x86_64.rpm`, and `OBSR_TEST_BOOT_SHA256` to the
//! verified SHA-256 of that artifact. Its `/boot` kernel and matching initrd
//! must boot with virtio-vsock and provide usable `modprobe` and `mkfs.ext4`.
//! Every attempt packs this RPM into frozen VMinstall; the worker reads no
//! host boot files. `/dev/kvm` and `/dev/vhost-vsock` must be accessible.
//!
//! The worker compare tests also require a disposable root runner with
//! `/usr/bin/build`, two CPUs, 8 GiB of usable RAM and
//! 5 GiB of free temporary storage. `OBSR_NATIVE_KVM_CGROUP` must name a
//! dedicated writable cgroup v2 directory with `cpu` and `memory` enabled in
//! its `cgroup.subtree_control`; each worker gets a separate child.
//!
//! From the workspace root, prepare shared replay inputs and then run:
//! ```text
//! bash crates/obsr-builder/tests/fixtures/leap_patch/prepare.sh /tmp/obsr-leap-patch
//! while read -r digest name epoch version rel arch; do
//!   file="$name-$version-$rel.$arch.rpm"
//!   repo=https://download.opensuse.org/distribution/leap/16.0/repo/oss
//!   if [ "$name" = build-mkbaselibs ]; then
//!     repo=https://download.opensuse.org/repositories/openSUSE:/Tools/16.1
//!   fi
//!   curl -fLSs "$repo/$arch/$file" \
//!     -o "/tmp/obsr-leap-patch/$file" &&
//!   printf '%s  %s\n' "$digest" "/tmp/obsr-leap-patch/$file" | sha256sum -c - || exit 1
//! done < crates/obsr-worker/tests/fixtures/legacy-kvm-rpms.lock
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch \
//!   cargo test --locked -p obsr-worker --test native_kvm -- --ignored --nocapture --test-threads=1 --skip buildtime_services
//! ```
//! For `buildtime_services_replay`, also prepare the independent service
//! fixture and set `OBSR_BUILDTIME_FIXTURE`. Only that test requires host
//! GNU tar with gzip, xz and zstd to inspect the generated source archives.
//! ```text
//! bash crates/obsr-builder/tests/fixtures/buildtime/prepare.sh /tmp/obsr-buildtime
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch OBSR_BUILDTIME_FIXTURE=/tmp/obsr-buildtime \
//!   cargo test -p obsr-worker --test native_kvm buildtime_services -- --ignored
//! ```
//! Docker is used only to inspect RPM headers and inspect/install the resulting
//! RPMs in the pinned offline Leap image, never to run the build under test.
//! Set `OBSR_NATIVE_KVM_RAW_CAPTURE` to an existing private directory to retain
//! GNU patch attempt evidence. This is harness evidence, not a production
//! commit receipt or a validated QA v1 bundle.

#[path = "../../obsr-builder/tests/fixtures/buildtime/support.rs"]
mod buildtime;
#[path = "../../obsr-builder/tests/fixtures/leap_patch/support.rs"]
mod fixture;
#[expect(
    dead_code,
    unused_imports,
    reason = "the TLS harness is shared with worker_tls"
)]
#[path = "support/native_kvm.rs"]
mod support;

use std::{
    borrow::Cow,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Seek as _},
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use fixture::{
    ARCH, ATTRIBUTE_PACKAGE, DISK, Fixture, MEMORY, has_log_line, install_and_apply, log_tail,
    verify_file_attributes,
};
use obsr_builder::{
    core::TrustedProfile,
    driver::{Cancellation, ReapError, RunRequest, RunResult},
    kvm::{
        self, BootPlan, VmBudget,
        extract::{CHILD_ARG, child_main},
    },
};
use obsr_proto::builder::v1::{
    Blob, BootstrapProfile, BuildLane, BuildSpec, CheckOutcome, Dependency, DependencyFlags,
    ExecutionProfile, FileRole, InputOrigin, InputOriginKind, IsolationClass, Nevra, Outcome,
    Phase, Sample, SampleKind, SampleProvenance, ServerIdentity, Start, StopReason, build_limits,
    build_spec::Identity, envelope::Body, tool_status,
};
use prost::Message;
use rustix::{
    io::Errno,
    process::{
        Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, pidfd_open, pidfd_send_signal, waitid,
    },
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

const VM: VmBudget = VmBudget {
    memory_bytes: MEMORY + 128 * 1024 * 1024,
    root_bytes: DISK + 256 * 1024 * 1024,
    jobs: 2,
};
const BOOT_NAME: &str = "kernel-obs-build";
const BOOT_FILENAME: &str = "kernel-obs-build-1-1.x86_64.rpm";
const BOOT_GRANT: u64 = 512 * 1024 * 1024;
const AGENT: &[u8] = include_bytes!(env!("OBSR_EMBEDDED_AGENT"));
const STOP_MARKER: &str = "obsr-native-kvm-ready-to-stop";
const ISOLATION_MARKER: &str = "obsr-native-kvm-isolation-ok";
const MEMORY_MARKER: &str = "obsr-native-kvm-memory-pressure";
const RECIPE_CHECK_MARKER: &str = "obsr-rpm-recipe-check-ran";
const LOW_MEMORY: u64 = 128 * 1024 * 1024;
const PROBE_ISOLATION: &str = r#"set -e
test "$(wc -l </proc/swaps)" -eq 1
awk '/^SwapTotal:/ { ok = ($2 == 0) } END { exit !ok }' /proc/meminfo
IFS= read -r supervisor </proc/1/cgroup
test "$supervisor" = '0::/'
IFS= read -r recipe </proc/self/cgroup
test "$recipe" = '0::/build'
test "$(cat /proc/self/cgroup)" = '0::/build'
test ! -e /sys/fs/cgroup/build
echo obsr-native-kvm-isolation-ok"#;
const PRESSURE_MEMORY: &str = r#"cat >obsr-memory-pressure.c <<'EOF'
static volatile unsigned char pages[256u * 1024u * 1024u];
int main(void) {
    for (unsigned int i = 0; i < sizeof pages; i += 4096u)
        pages[i] = 1;
    return 0;
}
EOF
gcc -O2 obsr-memory-pressure.c -o obsr-memory-pressure
echo obsr-native-kvm-memory-pressure
./obsr-memory-pressure"#;

#[derive(Clone, Copy)]
enum Scenario {
    Patch,
    Attributes,
    FileLimit,
    Cancel,
    Disconnect,
    LowMemory,
    InsufficientAllocation,
    Buildtime(buildtime::Case, buildtime::Tools),
    RecipeChecks(RecipeChecks),
}

#[derive(Clone, Copy, Debug)]
enum RecipeChecks {
    EnabledFailure,
    Disabled,
    EnabledSuccess,
    DisabledInvalidFileGroup,
}

impl RecipeChecks {
    const fn enabled(self) -> bool {
        matches!(self, Self::EnabledFailure | Self::EnabledSuccess)
    }

    fn recipe(self, recipe: &str) -> String {
        let status = if matches!(self, Self::EnabledSuccess) {
            0
        } else {
            42
        };
        let recipe = recipe.replacen(
            "\n%files\n",
            &format!("\n%check\necho {RECIPE_CHECK_MARKER}\nexit {status}\n\n%files\n"),
            1,
        );
        if matches!(self, Self::DisabledInvalidFileGroup) {
            recipe.replace("%attr(0751,root,root)", "%attr(0751,root,obsrbuild)")
        } else {
            recipe
        }
    }
}

impl Scenario {
    const fn run_id(self) -> &'static str {
        match self {
            Self::Patch => "native-kvm-patch",
            Self::Attributes => "native-kvm-attributes",
            Self::FileLimit => "native-kvm-file-limit",
            Self::Cancel => "native-kvm-cancel",
            Self::Disconnect => "native-kvm-disconnect",
            Self::LowMemory => "native-kvm-low-memory",
            Self::InsufficientAllocation => "native-kvm-insufficient-allocation",
            Self::Buildtime(..) => "native-kvm-buildtime-services",
            Self::RecipeChecks(RecipeChecks::EnabledFailure) => "native-kvm-check-fails",
            Self::RecipeChecks(RecipeChecks::Disabled) => "native-kvm-check-skipped",
            Self::RecipeChecks(RecipeChecks::EnabledSuccess) => "native-kvm-check-passes",
            Self::RecipeChecks(RecipeChecks::DisabledInvalidFileGroup) => {
                "native-kvm-check-skipped-invalid-file-group"
            }
        }
    }

    fn recipe(self, recipe: &str) -> Cow<'_, str> {
        let checks = match self {
            Self::Attributes => Cow::Borrowed(PROBE_ISOLATION),
            Self::Cancel | Self::Disconnect => {
                Cow::Owned(format!("sleep 180 &\necho {STOP_MARKER}\nwait"))
            }
            Self::LowMemory => Cow::Borrowed(PRESSURE_MEMORY),
            Self::RecipeChecks(case) => return Cow::Owned(case.recipe(recipe)),
            _ => return Cow::Borrowed(recipe),
        };
        recipe
            .replacen("\n%build\n", &format!("\n%build\n{checks}\n"), 1)
            .into()
    }
}

struct Attempt {
    result: Result<RunResult>,
    log: Vec<u8>,
    final_sample: Option<Sample>,
    // Stage output must remain available for the independent offline inspection.
    _staging: TempDir,
}

impl Attempt {
    fn expect(&self, expected: Outcome) -> Result<&RunResult> {
        let run = self.result.as_ref().map_err(|error| {
            anyhow::anyhow!("native build failed: {error:#}\n{}", log_tail(&self.log))
        })?;
        ensure!(
            run.report.outcome == expected as i32,
            "expected {expected:?}, got {:?}\n{}",
            run.report,
            log_tail(&self.log)
        );
        if expected == Outcome::Success {
            ensure!(
                run.report.checks.iter().any(|check| {
                    check.name == "file_validation" && check.outcome == CheckOutcome::Passed as i32
                }),
                "native output did not pass file validation: {:?}",
                run.report.checks
            );
        } else {
            ensure!(
                run.report.manifest.is_none() && run.artifacts.is_none(),
                "non-success outcome exposed artifacts"
            );
        }
        Ok(run)
    }

    fn final_build_sample(&self) -> Result<&Sample> {
        let sample = self
            .final_sample
            .as_ref()
            .context("missing final guest sample")?;
        ensure!(
            sample.provenance == SampleProvenance::Guest as i32
                && sample.phase == Some(Phase::Build as i32)
                && sample.cpu_usage_usec.is_some_and(|usage| usage > 0)
                && sample.memory_peak_bytes.is_some_and(|peak| peak > 0),
            "missing final build accounting in the guest report: {sample:?}"
        );
        Ok(sample)
    }
}

fn artifact(run: &RunResult, basename: &str, role: FileRole) -> Result<PathBuf> {
    let entry = run
        .report
        .manifest
        .as_ref()
        .context("success lacked a verified manifest")?
        .files
        .iter()
        .find(|file| {
            Path::new(&file.relative_name)
                .file_name()
                .is_some_and(|name| name == basename)
        })
        .with_context(|| format!("missing {basename} from verified manifest"))?;
    ensure!(
        entry.role == role as i32 && entry.size_bytes > 0,
        "invalid artifact: {entry:?}"
    );
    let path = run
        .artifacts
        .as_ref()
        .context("success lacked staged output")?
        .path()
        .join(&entry.relative_name);
    ensure!(
        path.metadata()?.len() == entry.size_bytes,
        "staged artifact size differs"
    );
    Ok(path)
}

fn run(boot_rpm: &FrozenBoot, fixture: &mut Fixture, scenario: Scenario) -> Result<Attempt> {
    let slot = tempdir()?;
    let staging = tempdir()?;
    let run_id = scenario.run_id();
    let profile = kvm::trusted_profile();
    let execution = execution_profile(&profile);
    let mut spec = match scenario {
        Scenario::Buildtime(case, tools) => case.spec(fixture, run_id, execution, tools)?,
        _ => fixture.spec(run_id, execution, true, |recipe| scenario.recipe(recipe))?,
    };
    if let Scenario::RecipeChecks(case) = scenario {
        spec.identity = Some(Identity::Server(ServerIdentity {
            job_id: 1,
            attempt: 1,
            lease_generation: 1,
            lane: BuildLane::Primary.into(),
        }));
        spec.checks
            .as_mut()
            .context("fixture check policy")?
            .recipe_checks = Some(case.enabled());
    }
    let limits = spec.limits.as_mut().context("fixture limits")?;
    limits.handshake_timeout_ms = 60_000;
    if matches!(scenario, Scenario::FileLimit) {
        // The attribute fixture emits a main RPM, a helper RPM and an SRPM.
        limits.max_output_files = 2;
    }
    if matches!(scenario, Scenario::LowMemory) {
        let Some(build_limits::Budget::StaticBudget(budget)) = limits.budget.as_mut() else {
            bail!("memory-pressure fixture requires a static guest budget");
        };
        // Keep VM RAM unchanged so only the build cgroup can run out of memory.
        budget.memory_bytes = LOW_MEMORY;
    }
    let (start, objects) = boot_rpm.freeze(fixture, spec, &profile)?;
    let cancellation = Cancellation::default();
    let mut log = Vec::new();
    let mut qemu = None;
    let mut final_sample = None;
    let budget = if matches!(scenario, Scenario::InsufficientAllocation) {
        VmBudget {
            memory_bytes: MEMORY - 1024 * 1024,
            ..VM
        }
    } else {
        VM
    };
    let result = kvm::execute_selected_in_cgroup(
        &profile,
        budget,
        slot.path(),
        None,
        RunRequest {
            run_id,
            start,
            objects: &objects,
            profile: &profile,
            staging: staging.path(),
            cancellation: &cancellation,
        },
        |objects, spec| {
            Ok(BootPlan::select(
                spec,
                objects,
                BOOT_GRANT,
                &cancellation,
                None,
                AGENT,
                true,
            )?)
        },
        |event| {
            if let Body::Sample(sample) = event
                && sample.kind == SampleKind::Final as i32
            {
                final_sample = Some(*sample);
            }
            if qemu.is_none()
                && matches!(scenario, Scenario::LowMemory)
                && matches!(event, Body::PhaseStarted(_))
            {
                qemu = Some(qemu_child());
            }
            if let Body::Log(chunk) = event {
                let tail = log.len().saturating_sub(STOP_MARKER.len() + 2);
                log.extend_from_slice(&chunk.data);
                if qemu.is_none()
                    && matches!(scenario, Scenario::Cancel | Scenario::Disconnect)
                    && has_log_line(&log[tail..], STOP_MARKER)
                {
                    qemu = Some(qemu_child().and_then(|fd| {
                        if matches!(scenario, Scenario::Disconnect) {
                            pidfd_send_signal(&fd, Signal::KILL)?;
                        }
                        Ok(fd)
                    }));
                    if matches!(scenario, Scenario::Cancel)
                        || qemu.as_ref().is_some_and(Result::is_err)
                    {
                        // Stop the sleeping recipe even if collecting its pidfd failed.
                        cancellation.stop(StopReason::Canceled);
                    }
                }
            }
        },
    );
    if matches!(
        scenario,
        Scenario::Cancel | Scenario::Disconnect | Scenario::LowMemory
    ) {
        let pidfd = qemu.with_context(|| {
            format!("QEMU was not observed for {run_id}:\n{}", log_tail(&log))
        })??;
        ensure!(
            matches!(
                waitid(
                    WaitId::PidFd(pidfd.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                ),
                Err(Errno::CHILD)
            ),
            "QEMU still running or unreaped after native execution returned"
        );
    }
    ensure!(
        slot.path().read_dir()?.next().is_none(),
        "native execution left VM scratch in its slot: {result:?}"
    );
    if !result.as_ref().is_ok_and(|run| run.artifacts.is_some()) {
        ensure!(
            staging.path().read_dir()?.next().is_none(),
            "failed native execution left staged output: {result:?}"
        );
    }
    Ok(Attempt {
        result,
        log,
        final_sample,
        _staging: staging,
    })
}

fn qemu_child() -> Result<OwnedFd> {
    // The synchronous launcher spawns QEMU on this test thread. Never signal a
    // sibling test's child, and use a pidfd so a reused PID cannot be signaled.
    let children = fs::read_to_string("/proc/thread-self/children")?;
    let mut children = children.split_ascii_whitespace();
    let pid = children
        .next()
        .context("native launcher did not spawn QEMU on this thread")?;
    ensure!(
        children.next().is_none(),
        "more than one native launcher child"
    );
    let fd = pidfd_open(
        Pid::from_raw(pid.parse()?).context("invalid QEMU PID")?,
        PidfdFlags::empty(),
    )?;
    let exe = fs::read_link(format!("/proc/{pid}/exe"))?;
    ensure!(
        exe.file_name()
            .is_some_and(|name| name == "qemu-system-x86_64"),
        "unexpected launcher child {exe:?}"
    );
    Ok(fd)
}

fn execution_profile(profile: &TrustedProfile) -> ExecutionProfile {
    ExecutionProfile {
        profile_id: profile.id.clone(),
        isolation: IsolationClass::Kvm.into(),
    }
}

struct FrozenBoot {
    path: PathBuf,
    sha256: [u8; 32],
}

impl FrozenBoot {
    fn load() -> Result<Self> {
        kvm::check_host()?;
        let path =
            PathBuf::from(env::var_os("OBSR_TEST_BOOT_RPM").context("set OBSR_TEST_BOOT_RPM")?)
                .canonicalize()?;
        let sha256 = hex::decode(env::var("OBSR_TEST_BOOT_SHA256")?)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("OBSR_TEST_BOOT_SHA256 must be a SHA-256 digest"))?;
        Ok(Self { path, sha256 })
    }

    fn freeze(
        &self,
        fixture: &Fixture,
        mut spec: BuildSpec,
        profile: &TrustedProfile,
    ) -> Result<(Start, File)> {
        let object_path = fixture.work.path().join("objects");
        let mut store = OpenOptions::new().write(true).open(&object_path)?;
        let disk_offset = store.seek(io::SeekFrom::End(0))?;
        let size_bytes = io::copy(&mut File::open(&self.path)?, &mut store)?;
        let inputs = spec.inputs.as_mut().context("missing fixture inputs")?;
        let id = inputs.objects.last().map_or(1, |object| object.id + 1);
        inputs.objects.push(Blob {
            id,
            disk_offset,
            size_bytes,
            sha256: self.sha256.to_vec(),
        });
        inputs
            .dependencies
            .as_mut()
            .context("fixture dependencies")?
            .entries
            .push(Dependency {
                object_id: id,
                nevra: Some(Nevra {
                    name: BOOT_NAME.into(),
                    version: Some("1".into()),
                    release: Some("1".into()),
                    arch: Some(ARCH.into()),
                    ..Default::default()
                }),
                binary: Some(BOOT_FILENAME.into()),
                origin: Some(InputOrigin {
                    kind: InputOriginKind::PublicObs.into(),
                    project: Some("openSUSE:Leap:16.0".into()),
                    repository: Some("standard".into()),
                    repository_arch: Some(ARCH.into()),
                    ..Default::default()
                }),
                flags: Some(DependencyFlags {
                    vminstall: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            });
        let install = inputs.install.as_mut().context("fixture install plan")?;
        install.bootstrap_profile = Some(BootstrapProfile {
            profile_id: profile.bootstrap_id.clone(),
            sha256: profile.bootstrap_sha256.to_vec(),
        });
        install
            .vminstall
            .as_mut()
            .context("fixture VM-install list")?
            .object_ids
            .push(id);
        // Virtio block capacity is in sectors; object spans exclude this padding.
        store.set_len((disk_offset + size_bytes).next_multiple_of(512))?;
        drop(store);
        let spec = spec.encode_to_vec();
        Ok((
            Start {
                spec_sha256: Sha256::digest(&spec).to_vec(),
                spec,
            },
            File::open(object_path)?,
        ))
    }

    fn comparison_plan(&self) -> Result<BootPlan> {
        let mut fixture = Fixture::prepare(true)?;
        let profile = kvm::trusted_profile();
        let run_id = "native-kvm-comparison-pin";
        let spec = fixture.spec(run_id, execution_profile(&profile), true, |recipe| {
            Cow::Borrowed(recipe)
        })?;
        let (start, objects) = self.freeze(&fixture, spec, &profile)?;
        let spec =
            obsr_builder::core::validate(&start, run_id, &profile, objects.metadata()?.len())?;
        Ok(BootPlan::select(
            &spec,
            &objects,
            BOOT_GRANT,
            &Cancellation::default(),
            None,
            AGENT,
            true,
        )?)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn worker_build_checks_project_certificate_from_tls_gateway() -> Result<()> {
    support::check_native_project_certificate(&FrozenBoot::load()?).await
}

#[tokio::main(flavor = "current_thread")]
async fn worker_build_checks_project_public_key_from_tls_gateway() -> Result<()> {
    support::check_native_project_public_key(&FrozenBoot::load()?).await
}

#[tokio::main(flavor = "current_thread")]
async fn worker_compare_rpm_publishes_only_obs_build() -> Result<()> {
    support::check_rpm_compare(&FrozenBoot::load()?).await
}

fn buildtime_services_replay() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut fixture = Fixture::prepare(true)?;
    buildtime::verify_replay(|case| {
        let built = run(
            &bundle,
            &mut fixture,
            Scenario::Buildtime(case, buildtime::Tools::Installed),
        )?;
        let result = built.expect(Outcome::Success)?;
        case.verify(
            &artifact(result, buildtime::BINARY, FileRole::MainPackage)?,
            &artifact(result, buildtime::SOURCE_RPM, FileRole::SourcePackage)?,
        )
    })?;

    let missing = run(
        &bundle,
        &mut fixture,
        Scenario::Buildtime(buildtime::Case::Zstd, buildtime::Tools::Absent),
    )?;
    let result = missing.expect(Outcome::InfrastructureFailure)?;
    ensure!(
        result.report.failure_stage == Some(Phase::Build.into())
            && log_tail(&missing.log).contains(buildtime::MISSING_TAR),
        "expected missing tar service in the build phase:\n{}",
        log_tail(&missing.log)
    );
    Ok(())
}

fn builds_rpm_and_srpm_and_installs_offline() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut patch = Fixture::prepare(false)?;
    let built = run(&bundle, &mut patch, Scenario::Patch)?;
    let replay = built.expect(Outcome::Success)?;
    let source = artifact(replay, &patch.source_rpm, FileRole::SourcePackage)?;
    ensure!(
        has_log_line(&built.log, "# TOTAL: 45") && has_log_line(&built.log, "# FAIL:  0"),
        "native builder did not run the pinned GNU patch tests:\n{}",
        log_tail(&built.log)
    );
    install_and_apply(
        &artifact(replay, &patch.binary, FileRole::MainPackage)?,
        &source,
    )
}

fn server_lane_recipe_check_policy_preserves_fatal_file_validation() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut fixture = Fixture::prepare(true)?;
    for case in [
        RecipeChecks::EnabledFailure,
        RecipeChecks::Disabled,
        RecipeChecks::EnabledSuccess,
        RecipeChecks::DisabledInvalidFileGroup,
    ] {
        let attempt = run(&bundle, &mut fixture, Scenario::RecipeChecks(case))?;
        ensure!(
            has_log_line(&attempt.log, RECIPE_CHECK_MARKER) == case.enabled(),
            "unexpected recipe check marker for {case:?}:\n{}",
            log_tail(&attempt.log)
        );
        match case {
            RecipeChecks::EnabledFailure => {
                let failed = attempt.expect(Outcome::RecipeFailure)?;
                ensure!(
                    failed.report.failure_stage == Some(Phase::Build.into()),
                    "recipe check failed outside rpmbuild: {:?}",
                    failed.report
                );
            }
            RecipeChecks::Disabled | RecipeChecks::EnabledSuccess => {
                let built = attempt.expect(Outcome::Success)?;
                artifact(built, &fixture.binary, FileRole::MainPackage)?;
                artifact(built, &fixture.source_rpm, FileRole::SourcePackage)?;
            }
            RecipeChecks::DisabledInvalidFileGroup => {
                let failed = attempt.expect(Outcome::RecipeFailure)?;
                ensure!(
                    failed.report.failure_stage == Some(Phase::Check.into())
                        && failed.report.checks.iter().any(|check| {
                            check.name == "file_validation"
                                && check.outcome == CheckOutcome::Failed as i32
                        })
                        && String::from_utf8_lossy(&attempt.log).contains(
                            "build user or group owns RPM file obsr-file-attributes-helper"
                        ),
                    "disabling recipe checks bypassed fatal RPM file validation:\n{}",
                    log_tail(&attempt.log)
                );
            }
        }
    }
    Ok(())
}

fn isolates_recipe_limits_and_preserves_packaged_permissions_and_caps() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut attrs = Fixture::prepare(true)?;
    let built = run(&bundle, &mut attrs, Scenario::Attributes)?;
    let checked = built.expect(Outcome::Success)?;
    ensure!(
        has_log_line(&built.log, ISOLATION_MARKER),
        "guest did not prove separate supervisor/build cgroups and zero swap:\n{}",
        log_tail(&built.log)
    );
    artifact(checked, &attrs.source_rpm, FileRole::SourcePackage)?;
    verify_file_attributes(
        &artifact(checked, &attrs.binary, FileRole::MainPackage)?,
        &artifact(
            checked,
            &format!("{ATTRIBUTE_PACKAGE}-helper-1-1.{ARCH}.rpm"),
            FileRole::Package,
        )?,
    )
}

fn rejects_insufficient_allocation_and_oversized_output() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut attrs = Fixture::prepare(true)?;
    let insufficient = run(&bundle, &mut attrs, Scenario::InsufficientAllocation)?;
    let Err(error) = insufficient.result else {
        bail!("QEMU allocation below the validated budget was not rejected");
    };
    ensure!(
        error.to_string().contains("validated build budget"),
        "unexpected budget rejection: {error:#}"
    );

    let capped = run(&bundle, &mut attrs, Scenario::FileLimit)?;
    let rejected = capped.expect(Outcome::InfrastructureFailure)?;
    ensure!(
        rejected.report.failure_stage == Some(Phase::Collect as i32)
            && String::from_utf8_lossy(&capped.log).contains("too many output artifacts"),
        "output file limit was not enforced in native collection:\n{}",
        log_tail(&capped.log)
    );
    Ok(())
}

fn cancellation_reaps_qemu_without_artifacts() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut attrs = Fixture::prepare(true)?;
    let stopped = run(&bundle, &mut attrs, Scenario::Cancel)?;
    stopped.expect(Outcome::Canceled)?;
    let sample = stopped.final_build_sample()?;
    ensure!(
        sample.oom_events == Some(0) && sample.oom_kills == Some(0),
        "cancel was not an OOM: {sample:?}"
    );
    Ok(())
}

fn cgroup_oom_reaps_qemu_and_reports_failure_without_artifacts() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut attrs = Fixture::prepare(true)?;
    let attempt = run(&bundle, &mut attrs, Scenario::LowMemory)?;
    let failed = attempt.expect(Outcome::RecipeFailure)?;
    ensure!(
        has_log_line(&attempt.log, MEMORY_MARKER)
            && failed.report.failure_stage == Some(Phase::Build as i32)
            && failed.report.tool_status.and_then(|status| status.status)
                == Some(tool_status::Status::Signal(u32::try_from(
                    Signal::KILL.as_raw()
                )?)),
        "memory pressure did not kill the build workload:\n{}",
        log_tail(&attempt.log)
    );
    let sample = attempt.final_build_sample()?;
    ensure!(
        failed.report.observations.last() == Some(sample)
            && sample.oom_events.is_some_and(|events| events > 0)
            && sample.oom_kills.is_some_and(|kills| kills > 0),
        "memory pressure was not recorded in the build cgroup: {sample:?}"
    );
    Ok(())
}

fn disconnection_reaps_qemu_without_partial_artifacts() -> Result<()> {
    let bundle = FrozenBoot::load()?;
    let mut attrs = Fixture::prepare(true)?;
    let dropped = run(&bundle, &mut attrs, Scenario::Disconnect)?;
    let Err(error) = dropped.result else {
        bail!("loss of the authenticated QEMU connection was not reported as a protocol error");
    };
    ensure!(
        !error.is::<ReapError>(),
        "lost guest was not reaped: {error:#}"
    );
    ensure!(
        error.chain().any(|cause| {
            cause.to_string().contains("disconnected")
                || cause.downcast_ref::<io::Error>().is_some_and(|error| {
                    matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    )
                })
        }),
        "unexpected error after QEMU disconnected: {error:#}"
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let first = args.next();
    if first.as_deref().is_some_and(|arg| arg == CHILD_ARG) {
        std::process::exit(child_main(args));
    }
    // Boot selection starts the restricted child by re-executing this binary.
    // Keep the real VM cases opt-in, just as they were under libtest.
    let mut list = false;
    let mut enabled = false;
    let mut exact = false;
    let mut filters = Vec::new();
    let mut skips = Vec::new();
    let mut args = first.into_iter().chain(args);
    while let Some(arg) = args.next() {
        let arg = arg.to_str().context("invalid test argument")?;
        match arg {
            "--ignored" | "--include-ignored" => enabled = true,
            "--list" => list = true,
            "--exact" => exact = true,
            "--nocapture" | "--show-output" | "--quiet" | "-q" => {}
            "--skip" => skips.push(args.next().context("missing --skip filter")?),
            "--test-threads" => {
                args.next().context("missing --test-threads value")?;
            }
            flag if flag.starts_with("--test-threads=") => {}
            other => filters.push(other.to_owned()),
        }
    }
    type Case = (&'static str, fn() -> Result<()>);
    let cases: &[Case] = &[
        (
            "worker_build_checks_project_certificate_from_tls_gateway",
            worker_build_checks_project_certificate_from_tls_gateway,
        ),
        (
            "worker_build_checks_project_public_key_from_tls_gateway",
            worker_build_checks_project_public_key_from_tls_gateway,
        ),
        (
            "worker_compare_rpm_publishes_only_obs_build",
            worker_compare_rpm_publishes_only_obs_build,
        ),
        ("buildtime_services_replay", buildtime_services_replay),
        (
            "builds_rpm_and_srpm_and_installs_offline",
            builds_rpm_and_srpm_and_installs_offline,
        ),
        (
            "server_lane_recipe_check_policy_preserves_fatal_file_validation",
            server_lane_recipe_check_policy_preserves_fatal_file_validation,
        ),
        (
            "isolates_recipe_limits_and_preserves_packaged_permissions_and_caps",
            isolates_recipe_limits_and_preserves_packaged_permissions_and_caps,
        ),
        (
            "rejects_insufficient_allocation_and_oversized_output",
            rejects_insufficient_allocation_and_oversized_output,
        ),
        (
            "cancellation_reaps_qemu_without_artifacts",
            cancellation_reaps_qemu_without_artifacts,
        ),
        (
            "cgroup_oom_reaps_qemu_and_reports_failure_without_artifacts",
            cgroup_oom_reaps_qemu_and_reports_failure_without_artifacts,
        ),
        (
            "disconnection_reaps_qemu_without_partial_artifacts",
            disconnection_reaps_qemu_without_partial_artifacts,
        ),
    ];
    for &(name, run) in cases {
        let matches = |filter: &str| {
            if exact {
                name == filter
            } else {
                name.contains(filter)
            }
        };
        if (!filters.is_empty() && !filters.iter().any(|filter| matches(filter)))
            || skips
                .iter()
                .any(|filter| filter.to_str().is_some_and(matches))
        {
            continue;
        }
        if list {
            println!("{name}: test");
        } else if enabled {
            ensure!(
                cfg!(all(target_os = "linux", target_arch = "x86_64")),
                "native KVM acceptance requires Linux x86_64"
            );
            run().with_context(|| format!("{name} failed"))?;
            println!("{name}: ok");
        }
    }
    Ok(())
}
