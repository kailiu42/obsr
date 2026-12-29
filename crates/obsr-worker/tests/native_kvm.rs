// SPDX-License-Identifier: GPL-2.0-or-later
//! Real native QEMU/vsock acceptance on Linux x86_64; no emulation fallback.
//!
//! Install a host-managed native runner archive (default
//! `/usr/lib/obsr/native-runner.cpio` or `OBSR_NATIVE_KVM_RUNNER`) with the
//! `leap16-rpm-v1` bootstrap identity and SHA-256 of the checked-in `rpms.lock`,
//! plus `/boot/kernel.obs.guest` and `/boot/initrd.obs.guest` (or explicit
//! `OBSR_NATIVE_KVM_FALLBACK_KERNEL` and `OBSR_NATIVE_KVM_FALLBACK_INITRD`).
//! `/dev/kvm` and `/dev/vhost-vsock` must be accessible.
//!
//! The worker compare tests also require a disposable root runner with
//! `/usr/bin/build`, obs-build's KVM kernel/initrd, two CPUs, 7 GiB of RAM and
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

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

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
    io,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use fixture::{
    ARCH, ATTRIBUTE_PACKAGE, BOOTSTRAP, DISK, Fixture, LOCK, MEMORY, has_log_line,
    install_and_apply, log_tail, verify_file_attributes,
};
use obsr_builder::{
    driver::{Cancellation, ReapError, RunRequest, RunResult},
    kvm::{self, BootPlan, VmBudget},
};
use obsr_proto::builder::v1::{
    BuildLane, CheckOutcome, ExecutionProfile, FileRole, IsolationClass, Outcome, Phase, Sample,
    SampleKind, SampleProvenance, ServerIdentity, Start, StopReason, build_limits,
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

fn run(bundle: &BootPlan, fixture: &mut Fixture, scenario: Scenario) -> Result<Attempt> {
    let slot = tempdir()?;
    let staging = tempdir()?;
    let run_id = scenario.run_id();
    let profile = ExecutionProfile {
        profile_id: bundle.profile().id.clone(),
        isolation: IsolationClass::Kvm.into(),
    };
    let mut spec = match scenario {
        Scenario::Buildtime(case, tools) => case.spec(fixture, run_id, profile, tools)?,
        _ => fixture.spec(run_id, profile, true, |recipe| scenario.recipe(recipe))?,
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
    let spec = spec.encode_to_vec();
    let start = Start {
        spec_sha256: Sha256::digest(&spec).to_vec(),
        spec,
    };
    let object_path = fixture.work.path().join("objects");
    // Virtio block capacity is in sectors; object spans exclude this padding.
    let objects = OpenOptions::new().write(true).open(&object_path)?;
    let size = objects.metadata()?.len();
    objects.set_len(size.div_ceil(512) * 512)?;
    drop(objects);
    let objects = File::open(&object_path)?;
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
    let result = kvm::execute(
        bundle,
        budget,
        slot.path(),
        RunRequest {
            run_id,
            start,
            objects: &objects,
            profile: bundle.profile(),
            staging: staging.path(),
            cancellation: &cancellation,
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

fn host_boot_plan() -> Result<BootPlan> {
    let runner = env::var_os("OBSR_NATIVE_KVM_RUNNER").map(PathBuf::from);
    let fallback_kernel = env::var_os("OBSR_NATIVE_KVM_FALLBACK_KERNEL").map(PathBuf::from);
    let fallback_initrd = env::var_os("OBSR_NATIVE_KVM_FALLBACK_INITRD").map(PathBuf::from);
    let fallback = match (&fallback_kernel, &fallback_initrd) {
        (Some(kernel), Some(initrd)) => Some((kernel.as_path(), initrd.as_path())),
        (None, None) => None,
        _ => bail!(
            "set both OBSR_NATIVE_KVM_FALLBACK_KERNEL and OBSR_NATIVE_KVM_FALLBACK_INITRD or omit both"
        ),
    };
    let bundle = BootPlan::load(runner.as_deref(), fallback)?;
    let lock_digest: [u8; 32] = Sha256::digest(LOCK).into();
    ensure!(
        bundle.profile().bootstrap_id == BOOTSTRAP
            && bundle.profile().bootstrap_sha256 == lock_digest,
        "host-managed runner must bind {BOOTSTRAP} to rpms.lock (sha256 {})",
        hex::encode(lock_digest)
    );
    bundle.probe()?;
    Ok(bundle)
}

#[tokio::test]
#[ignore = "requires obs-build KVM, a host-managed native KVM runner/kernel pair and verified Leap RPM fixtures"]
async fn worker_build_checks_project_certificate_from_tls_gateway() -> Result<()> {
    support::check_native_project_certificate(&host_boot_plan()?).await
}

#[tokio::test]
#[ignore = "requires obs-build KVM, a host-managed native KVM runner/kernel pair and verified Leap RPM fixtures"]
async fn worker_build_checks_project_public_key_from_tls_gateway() -> Result<()> {
    support::check_native_project_public_key(&host_boot_plan()?).await
}

#[tokio::test]
#[ignore = "requires obs-build KVM, a host-managed native KVM runner/kernel pair and verified Leap RPM fixtures"]
async fn worker_compare_rpm_publishes_only_obs_build() -> Result<()> {
    support::check_rpm_compare(&host_boot_plan()?).await
}

#[test]
#[ignore = "requires a signed native KVM bundle and pinned Leap build-time service fixtures"]
fn buildtime_services_replay() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn builds_rpm_and_srpm_and_installs_offline() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn server_lane_recipe_check_policy_preserves_fatal_file_validation() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn isolates_recipe_limits_and_preserves_packaged_permissions_and_caps() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn rejects_insufficient_allocation_and_oversized_output() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn cancellation_reaps_qemu_without_artifacts() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn cgroup_oom_reaps_qemu_and_reports_failure_without_artifacts() -> Result<()> {
    let bundle = host_boot_plan()?;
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

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn disconnection_reaps_qemu_without_partial_artifacts() -> Result<()> {
    let bundle = host_boot_plan()?;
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
