// SPDX-License-Identifier: GPL-2.0-or-later
//! Real native QEMU/vsock acceptance on Linux x86_64; no emulation fallback.
//!
//! Set `OBSR_NATIVE_KVM_BUNDLE` to an administrator-prepared, signed local boot
//! bundle with the `leap16-rpm-v1` bootstrap identity and SHA-256 of the checked-in
//! `rpms.lock`. Set `OBSR_NATIVE_KVM_PUBLIC_KEY` to the trusted Ed25519 public key
//! (64 hex digits). The bundle needs a native guest kernel, initramfs/guest agent,
//! firmware, and notices. `/dev/kvm` and `/dev/vhost-vsock` must be accessible.
//!
//! From the workspace root, prepare shared replay inputs and then run:
//! ```text
//! bash crates/obsr-builder/tests/fixtures/leap_patch/prepare.sh /tmp/obsr-leap-patch
//! OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch \
//!   cargo test --locked -p obsr-worker --test native_kvm -- --ignored --nocapture
//! ```
//! Docker is used only to inspect/install the resulting RPMs in the pinned Leap
//! image with networking disabled, never to run the build under test.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "../../obsr-builder/tests/fixtures/leap_patch/support.rs"]
mod fixture;

use std::{
    borrow::Cow,
    env,
    fs::{self, File, OpenOptions},
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use fixture::{
    ARCH, ATTRIBUTE_PACKAGE, BOOTSTRAP, DISK, Fixture, LOCK, MEMORY, has_log_line,
    install_and_apply, log_tail, verify_file_attributes,
};
use obsr_builder::{
    driver::{Cancellation, ReapError, RunRequest, RunResult},
    kvm::{self, Bundle, VmBudget},
};
use obsr_proto::builder::v1::{
    CheckOutcome, ExecutionProfile, FileRole, IsolationClass, Outcome, Phase, Start, StopReason,
    envelope::Body,
};
use prost::Message;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

const VM: VmBudget = VmBudget {
    memory_bytes: MEMORY + 128 * 1024 * 1024,
    root_bytes: DISK + 256 * 1024 * 1024,
    jobs: 2,
};
const STOP_MARKER: &str = "obsr-native-kvm-ready-to-stop";
const NO_SWAP: &str = "obsr-native-kvm-no-swap";
const PROBE_NO_SWAP: &str = r#"test "$(wc -l </proc/swaps)" -eq 1
awk '/^SwapTotal:/ { ok = ($2 == 0) } END { exit !ok }' /proc/meminfo
echo obsr-native-kvm-no-swap"#;

#[derive(Clone, Copy)]
enum Scenario {
    Patch,
    Attributes,
    FileLimit,
    Cancel,
    Disconnect,
    InsufficientAllocation,
}

impl Scenario {
    const fn run_id(self) -> &'static str {
        match self {
            Self::Patch => "native-kvm-patch",
            Self::Attributes => "native-kvm-attributes",
            Self::FileLimit => "native-kvm-file-limit",
            Self::Cancel => "native-kvm-cancel",
            Self::Disconnect => "native-kvm-disconnect",
            Self::InsufficientAllocation => "native-kvm-insufficient-allocation",
        }
    }

    fn recipe(self, recipe: &str) -> Cow<'_, str> {
        let checks = match self {
            Self::Attributes => PROBE_NO_SWAP.to_owned(),
            Self::Cancel | Self::Disconnect => format!("echo {STOP_MARKER}\nsleep 180"),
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

fn run(bundle: &Bundle, fixture: &mut Fixture, scenario: Scenario) -> Result<Attempt> {
    let slot = tempdir()?;
    let staging = tempdir()?;
    let run_id = scenario.run_id();
    let mut spec = fixture.spec(
        run_id,
        ExecutionProfile {
            profile_id: bundle.profile().id.clone(),
            isolation: IsolationClass::Kvm.into(),
        },
        true,
        |recipe| scenario.recipe(recipe),
    )?;
    let limits = spec.limits.as_mut().context("fixture limits")?;
    limits.handshake_timeout_ms = 60_000;
    if matches!(scenario, Scenario::FileLimit) {
        // The attribute fixture emits a main RPM, a helper RPM and an SRPM.
        limits.max_output_files = 2;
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
    let mut signaled = None;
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
            if let Body::Log(chunk) = event {
                let tail = log.len().saturating_sub(STOP_MARKER.len() + 2);
                log.extend_from_slice(&chunk.data);
                if signaled.is_none()
                    && matches!(scenario, Scenario::Cancel | Scenario::Disconnect)
                    && has_log_line(&log[tail..], STOP_MARKER)
                {
                    signaled = Some(qemu_child().and_then(|fd| {
                        if matches!(scenario, Scenario::Disconnect) {
                            pidfd_send_signal(&fd, Signal::KILL)?;
                        }
                        Ok(fd)
                    }));
                    if matches!(scenario, Scenario::Cancel)
                        || signaled.as_ref().is_some_and(Result::is_err)
                    {
                        // Stop the sleeping recipe even if collecting its pidfd failed.
                        cancellation.stop(StopReason::Canceled);
                    }
                }
            }
        },
    );
    if matches!(scenario, Scenario::Cancel | Scenario::Disconnect) {
        let pidfd = signaled
            .with_context(|| format!("recipe never reached stop marker:\n{}", log_tail(&log)))??;
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        ensure!(
            poll(&mut fds, Some(&now))? == 1,
            "QEMU still running after native execution returned"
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

fn signed_bundle() -> Result<Bundle> {
    let bundle_dir = env::var_os("OBSR_NATIVE_KVM_BUNDLE").context("set OBSR_NATIVE_KVM_BUNDLE")?;
    let mut public_key = [0; 32];
    hex::decode_to_slice(
        env::var("OBSR_NATIVE_KVM_PUBLIC_KEY").context("set OBSR_NATIVE_KVM_PUBLIC_KEY")?,
        &mut public_key,
    )
    .context("expected 64 hex digits in OBSR_NATIVE_KVM_PUBLIC_KEY")?;
    let bundle = Bundle::load(Path::new(&bundle_dir), public_key)?;
    let lock_digest: [u8; 32] = Sha256::digest(LOCK).into();
    ensure!(
        bundle.profile().bootstrap_id == BOOTSTRAP
            && bundle.profile().bootstrap_sha256 == lock_digest,
        "signed bundle must bind {BOOTSTRAP} to rpms.lock (sha256 {})",
        hex::encode(lock_digest)
    );
    bundle.probe()?;
    Ok(bundle)
}

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn builds_rpm_and_srpm_and_installs_offline() -> Result<()> {
    let bundle = signed_bundle()?;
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
fn has_no_swap_and_preserves_packaged_permissions_and_caps() -> Result<()> {
    let bundle = signed_bundle()?;
    let mut attrs = Fixture::prepare(true)?;
    let built = run(&bundle, &mut attrs, Scenario::Attributes)?;
    let checked = built.expect(Outcome::Success)?;
    ensure!(
        has_log_line(&built.log, NO_SWAP),
        "guest did not prove zero swaps:\n{}",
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
    let bundle = signed_bundle()?;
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
    let bundle = signed_bundle()?;
    let mut attrs = Fixture::prepare(true)?;
    run(&bundle, &mut attrs, Scenario::Cancel)?.expect(Outcome::Canceled)?;
    Ok(())
}

#[test]
#[ignore = "requires a signed native KVM bundle and verified Leap RPM fixtures"]
fn disconnection_reaps_qemu_without_partial_artifacts() -> Result<()> {
    let bundle = signed_bundle()?;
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
