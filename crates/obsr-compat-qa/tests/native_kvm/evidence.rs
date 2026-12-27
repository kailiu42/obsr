//! Offline checker for one authorized RFC-0008/0009 pool run. `expected.json`
//! is the operator's pre-run v2 lock; `observed.json` is a projection of the
//! saved captures. A `proof` path is relative to the case directory and must
//! name a distinct, nonempty capture. The checker does not authenticate the
//! collector, parse the raw captures, or attest the project guest.

use std::{
    collections::HashSet,
    env,
    ffi::OsStr,
    fs,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};

use super::install::{
    Discovery, FixedRotation, Install, Reconnect, ReleaseLock, validate_discovery,
    validate_fixed_rotation, validate_install, validate_reconnect,
};
use super::release::ReleaseSummary;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn qemu(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::X86_64 => ("qemu-system-x86_64", "q35", "ttyS0"),
            Self::Aarch64 => ("qemu-system-aarch64", "virt,gic-version=host", "ttyAMA0"),
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Rpm {
    nevra: String,
    repository: String,
    sha256: String,
}

impl Rpm {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.nevra.starts_with("kernel-obs-build-")
                && self
                    .repository
                    .split_once('/')
                    .is_some_and(|(project, repo)| {
                        !project.is_empty() && !repo.is_empty() && !repo.contains('/')
                    }),
            "expected kernel-obs-build NEVRA and project/repository origin"
        );
        sha256(&self.sha256)
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Boot {
    pub(super) kernel_sha256: String,
    pub(super) initrd_sha256: String,
    // SHA-256 of raw initrd, zero-padded to 4 bytes, followed by runner overlay.
    pub(super) combined_initrd_sha256: String,
    pub(super) overlay_sha256: String,
    pub(super) profile_sha256: String,
    pub(super) composition_sha256: String,
}

impl Boot {
    fn validate(&self) -> Result<()> {
        for digest in [
            &self.kernel_sha256,
            &self.initrd_sha256,
            &self.combined_initrd_sha256,
            &self.overlay_sha256,
            &self.profile_sha256,
            &self.composition_sha256,
        ] {
            sha256(digest)?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FixedLock {
    pub(super) boot: Boot,
    pub(super) guest_release: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectLock {
    pub(super) rpm: Rpm,
    pub(super) boot: Boot,
    pub(super) guest_release: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureLock {
    rpm: Rpm,
    boot: Boot,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InputLock {
    rpm: Rpm,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    version: u32,
    arch: Arch,
    release: ReleaseLock,
    project_a: ProjectLock,
    project_b: ProjectLock,
    fixed: FixedLock,
    explicit_pair: Boot,
    bad_package: InputLock,
    missing_vsock: FailureLock,
    incomplete_handshake: FailureLock,
    early_exit: FailureLock,
    root_rotation: FixedLock,
    budgets: Limits,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    input_bytes: u64,
    memory: MemoryLimit,
    filesystem_bytes: u64,
    output_bytes: u64,
    output_files: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryLimit {
    available_bytes: u64,
    vm_overhead_bytes: u64,
    guest_reserved_bytes: u64,
}

impl MemoryLimit {
    fn advertised(&self) -> Result<u64> {
        ensure!(
            self.guest_reserved_bytes > 0,
            "guest memory reserve must be positive"
        );
        self.available_bytes
            .checked_sub(self.vm_overhead_bytes)
            .and_then(|bytes| bytes.checked_sub(self.guest_reserved_bytes))
            .filter(|&bytes| bytes > 0)
            .context("locked memory cannot cover VM overhead and guest reserve")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Policy {
    ProjectFirst,
    PinnedOnly,
    LocalFixed,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Project,
    Fixed,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    run: String,
    pub(super) source: Source,
    // RPM from the selected-boot trace, not copied from the resolved inputs.
    rpm: Option<Rpm>,
    boot: Boot,
    transport: String,
    pub(super) argv: Vec<String>,
    // Hashes from the FDs referenced by argv, independent of the boot trace.
    descriptor_hashes: Option<Descriptors>,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptors {
    kernel_sha256: String,
    initrd_sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
enum Lane {
    Control,
    Log,
    Artifact,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
enum DriverMode {
    Builtin,
    Module,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Drivers {
    virtio_pci: DriverMode,
    virtio_blk: DriverMode,
    vsock: DriverMode,
    ext4: DriverMode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Guest {
    run: String,
    release: String,
    // Common collector order, not a per-VM clock.
    sequence: u64,
    drivers: Drivers,
    root_assembled: bool,
    telemetry_samples: u64,
    proof: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptId {
    pub(super) job_id: u64,
    pub(super) attempt: u32,
    pub(super) lease_id: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Succeeded,
    Failed,
    Badhost,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Input,
    Handshake,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    id: AttemptId,
    outcome: Outcome,
    boot_failure: Option<Stage>,
    sequence: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    // The first and all later assignments for the job, through the end of the
    // observation window. `finishes` counts durable finish events, not RPCs.
    assignments: Vec<AttemptId>,
    finishes: Vec<Settlement>,
    requeues: u64,
    badhost_records: u64,
    sizing_retries: u64,
    training_samples: u64,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    name: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    qemu_processes: u64,
    helper_processes: u64,
    open_boot_fds: u64,
    transient_paths: u64,
    slot_released: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerAttempt {
    pub(super) id: AttemptId,
    pub(super) worker: String,
    pub(super) slot: u32,
    policy: Policy,
    // The boot-eligible resolved candidate, not the repository's latest RPM.
    resolved: Option<Rpm>,
    selections: Vec<Selection>,
    authenticated_lanes: Vec<Lane>,
    ready: bool,
    started: bool,
    log_bytes: u64,
    packages: Vec<Artifact>,
    ledger: Ledger,
    cleanup: Cleanup,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Success {
    pub(super) attempt: ServerAttempt,
    guest: Guest,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    previous_sha256: String,
    published_sha256: String,
    sequence: u64,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Running {
    id: AttemptId,
    run: String,
    sequence: u64,
    boot: Boot,
    guest_release: String,
    // A marker emitted by the original guest after B reached its guest
    // marker, coupled with the still-active A lease from the collector.
    still_running: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    attempt: ServerAttempt,
    qemu_exit_before_ready: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    resolved: Rpm,
    policy: Policy,
    selections: Vec<Selection>,
    guest: Guest,
    authenticated_lanes: Vec<Lane>,
    log_bytes: u64,
    packages: Vec<Artifact>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootRotation {
    rotated: Local,
    initial_key: String,
    same_pair_key: String,
    rotated_key: String,
    same_pair_reused: bool,
    rotated_reused: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HostFaultKind {
    KvmUnavailable,
    VhostUnavailable,
    QemuExec,
    HostIo,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostFault {
    attempt: ServerAttempt,
    fault: HostFaultKind,
    // Accepted Badhost commits requeue; they are not durable finish events.
    result: Settlement,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    attempt: ServerAttempt,
    exit_code: u8,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Oom {
    attempt: ServerAttempt,
    host_oom_kills_before: u64,
    host_oom_kills_after: u64,
    accepted_oom_kills: u64,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    attempt: ServerAttempt,
    requested_sequence: u64,
    late_success_accepted: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetSample<T> {
    run: T,
    effective_limit: u64,
    requested: u64,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetBoundary<T, U> {
    within: T,
    over: U,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverBudget {
    attempt: ServerAttempt,
    rejected_at_limit: bool,
}

type BuildBoundary = BudgetBoundary<BudgetSample<Success>, BudgetSample<OverBudget>>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryAdmission {
    available_bytes: u64,
    advertised_bytes: u64,
    requested_bytes: u64,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmittedMemory {
    admission: MemoryAdmission,
    success: Success,
    vm_memory_bytes: u64,
    cgroup_memory_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectedMemory {
    admission: MemoryAdmission,
    job_id: u64,
    scanned_sequence: u64,
    observed_sequence: u64,
    state: String,
    ledger: Ledger,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Budgets {
    input_bytes: BuildBoundary,
    memory: BudgetBoundary<AdmittedMemory, RejectedMemory>,
    filesystem_bytes: BuildBoundary,
    output_bytes: BuildBoundary,
    output_files: BuildBoundary,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recoveries {
    bad_package: Success,
    missing_vsock: Success,
    incomplete_handshake: Success,
    early_exit: Success,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    version: u32,
    arch: Arch,
    worker_slots: u32,
    pool_proof: PathBuf,
    install: Install,
    discovery: Discovery,
    project_a: Success,
    project_rpm_replaced: Replacement,
    project_b: Success,
    project_a_running: Running,
    fallback: Success,
    pinned: Success,
    local: Local,
    bad_package: Failure,
    missing_vsock: Failure,
    incomplete_handshake: Failure,
    early_exit: Failure,
    recovery: Recoveries,
    fixed_rotation: FixedRotation,
    reconnect: Reconnect,
    host_fault: HostFault,
    recipe_failure: Recipe,
    oom: Oom,
    cancel: Cancel,
    budgets: Budgets,
    root_rotation: RootRotation,
}

pub(super) fn sha256(text: &str) -> Result<()> {
    ensure!(
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected lowercase SHA-256, got {text:?}"
    );
    Ok(())
}

fn unique_value<'a>(argv: &'a [String], flag: &str) -> Result<&'a str> {
    let mut positions = argv.iter().enumerate().filter(|(_, arg)| *arg == flag);
    let (index, _) = positions
        .next()
        .with_context(|| format!("missing {flag}"))?;
    ensure!(positions.next().is_none(), "repeated {flag}");
    argv.get(index + 1)
        .filter(|value| !value.is_empty() && !value.starts_with('-'))
        .map(String::as_str)
        .with_context(|| format!("missing argument for {flag}"))
}

fn check_argv(arch: Arch, run: &str, argv: &[String]) -> Result<()> {
    let (binary, machine, uart) = arch.qemu();
    ensure!(
        argv.first().and_then(|arg| Path::new(arg).file_name()) == Some(OsStr::new(binary)),
        "expected native {binary} command"
    );
    for (flag, expected) in [("-machine", machine), ("-accel", "kvm"), ("-cpu", "host")] {
        ensure!(
            unique_value(argv, flag)? == expected,
            "{flag} must be {expected}"
        );
    }
    for arg in argv {
        let key = arg.split_once('=').map_or(arg.as_str(), |(key, _)| key);
        let option = key.trim_start_matches('-');
        ensure!(
            key == option
                || !(matches!(option, "bios" | "pflash" | "readconfig" | "M")
                    || (matches!(
                        option,
                        "machine" | "accel" | "cpu" | "kernel" | "initrd" | "append"
                    ) && (key.starts_with("--") || key != arg))),
            "unexpected QEMU option {arg:?}"
        );
        let lower = arg.to_ascii_lowercase();
        ensure!(
            !["pflash", "ovmf", "aavmf", "tcg"]
                .iter()
                .any(|word| lower.contains(word)),
            "explicit firmware or TCG in QEMU argv: {arg:?}"
        );
    }
    for flag in ["-kernel", "-initrd"] {
        let value = unique_value(argv, flag)?;
        ensure!(
            value
                .strip_prefix("/proc/")
                .and_then(|tail| tail.split_once("/fd/"))
                .is_some_and(|(pid, fd)| {
                    (pid == "self" || pid.parse::<u32>().is_ok_and(|pid| pid > 0))
                        && fd.parse::<u32>().is_ok()
                }),
            "{flag} must reference the captured direct-boot file descriptor"
        );
    }
    let append = unique_value(argv, "-append")?;
    let parameter = |key: &str| -> Result<&str> {
        let mut values = append.split_ascii_whitespace().filter_map(|arg| {
            arg.split_once('=')
                .and_then(|(name, value)| (name == key).then_some(value))
        });
        let value = values
            .next()
            .with_context(|| format!("missing {key} in -append"))?;
        ensure!(values.next().is_none(), "repeated {key} in -append");
        Ok(value)
    };
    ensure!(
        parameter("rdinit")? == "/obsr/runner",
        "wrong runner entry point"
    );
    ensure!(parameter("console")? == uart, "wrong native console");
    ensure!(
        parameter("obsr.run")? == run,
        "QEMU argv run does not match selected run"
    );
    let mut ports = HashSet::new();
    for port in parameter("obsr.vsock")?.split(',') {
        let port: u32 = port.parse().context("invalid vsock port")?;
        ensure!(
            port > 0 && ports.insert(port),
            "duplicate or zero vsock port"
        );
    }
    ensure!(ports.len() == 3, "expected three distinct vsock ports");
    ensure!(
        argv.windows(2).any(|pair| {
            pair[0] == "-device"
                && pair[1]
                    .strip_prefix("vhost-vsock-pci,guest-cid=")
                    .and_then(|cid| cid.parse::<u32>().ok())
                    .is_some_and(|cid| cid > 2)
        }),
        "missing native vhost-vsock device"
    );
    Ok(())
}

pub(super) fn selected<'a>(
    selections: &'a [Selection],
    rpm: Option<&Rpm>,
    boot: &Boot,
) -> Result<&'a Selection> {
    let [selection] = selections else {
        anyhow::bail!(
            "expected exactly one selected boot, got {}",
            selections.len()
        );
    };
    let source = if rpm.is_some() {
        Source::Project
    } else {
        Source::Fixed
    };
    ensure!(
        selection.source == source && selection.rpm.as_ref() == rpm,
        "selected boot source does not match the locked source: got {:?} {:?}",
        selection.source,
        selection.rpm
    );
    ensure!(
        &selection.boot == boot,
        "selected boot hashes for {} do not match the lock: got {:?}, expected {boot:?}",
        selection.run,
        selection.boot
    );
    Ok(selection)
}

fn final_settlement(
    id: AttemptId,
    ledger: &Ledger,
    outcome: Outcome,
    boot_failure: Option<Stage>,
) -> Result<&Settlement> {
    ensure!(
        ledger.assignments.as_slice() == [id] && ledger.requeues == 0,
        "{id:?}: expected one assignment and no requeue"
    );
    let [finished] = ledger.finishes.as_slice() else {
        anyhow::bail!(
            "{id:?}: expected exactly one durable finish, got {}",
            ledger.finishes.len()
        );
    };
    ensure!(
        finished.id == id && finished.outcome == outcome && finished.boot_failure == boot_failure,
        "{id:?}: expected {outcome:?} / {boot_failure:?}, got {finished:?}"
    );
    ensure!(
        finished.sequence > 0 && ledger.badhost_records == 0 && ledger.sizing_retries == 0,
        "{id:?}: missing settlement order or unexpected badhost/sizing retry"
    );
    Ok(finished)
}

fn lanes(observed: &[Lane]) -> Result<HashSet<Lane>> {
    let distinct: HashSet<_> = observed.iter().copied().collect();
    ensure!(
        distinct.len() == observed.len(),
        "duplicate authenticated lane"
    );
    Ok(distinct)
}

fn rpm_products(packages: &[Artifact]) -> Result<()> {
    ensure!(!packages.is_empty(), "missing real RPM artifact");
    for product in packages {
        ensure!(
            product.name.ends_with(".rpm") && !product.name.contains('/'),
            "expected RPM binary name, got {:?}",
            product.name
        );
        sha256(&product.sha256)?;
    }
    Ok(())
}

fn candidate(attempt: &ServerAttempt, policy: Policy, rpm: Option<&Rpm>) -> Result<()> {
    ensure!(
        attempt.policy == policy && attempt.resolved.as_ref() == rpm,
        "resolved boot input or policy does not match lock: got {:?} {:?}",
        attempt.policy,
        attempt.resolved
    );
    Ok(())
}

pub(super) struct Validator<'a> {
    root: &'a Path,
    arch: Arch,
    proofs: HashSet<PathBuf>,
    jobs: HashSet<u64>,
    runs: HashSet<String>,
}

impl Validator<'_> {
    pub(super) fn proof(&mut self, path: &Path) -> Result<()> {
        ensure!(
            path.components().next().is_some()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
            "proof must be a relative capture path: {}",
            path.display()
        );
        let mut resolved = self.root.join(path);
        resolved = resolved
            .canonicalize()
            .with_context(|| format!("missing raw proof {}", path.display()))?;
        ensure!(
            resolved.starts_with(self.root)
                && !["expected.json", "observed.json"]
                    .into_iter()
                    .any(|name| resolved == self.root.join(name)),
            "raw proof is not a capture beneath the case directory: {}",
            path.display()
        );
        let metadata = resolved
            .metadata()
            .with_context(|| format!("cannot inspect raw proof {}", path.display()))?;
        ensure!(
            metadata.is_file() && metadata.len() != 0,
            "empty or non-file raw proof {}",
            path.display()
        );
        ensure!(
            self.proofs.insert(resolved),
            "raw proof reused: {}",
            path.display()
        );
        Ok(())
    }

    fn attempt(&mut self, attempt: &ServerAttempt) -> Result<()> {
        let id = attempt.id;
        ensure!(
            id.job_id > 0 && id.attempt > 0 && id.lease_id > 0 && !attempt.worker.trim().is_empty(),
            "missing job, attempt, lease, or worker identity: {id:?}"
        );
        ensure!(
            self.jobs.insert(id.job_id),
            "job reused by another scenario: {}",
            id.job_id
        );
        self.proof(&attempt.ledger.proof)?;
        let cleanup = &attempt.cleanup;
        self.proof(&cleanup.proof)?;
        ensure!(
            cleanup.qemu_processes == 0
                && cleanup.helper_processes == 0
                && cleanup.open_boot_fds == 0
                && cleanup.transient_paths == 0
                && cleanup.slot_released,
            "VM, helper, descriptor, transient files, or slot not reclaimed: {id:?}"
        );
        for selection in &attempt.selections {
            let run = format!("{}.{}.{}", id.job_id, id.attempt, id.lease_id);
            ensure!(
                selection.run == run,
                "selected run {:?} does not match attempt {run}",
                selection.run
            );
            self.selection(selection)?;
        }
        Ok(())
    }

    pub(super) fn selection(&mut self, selection: &Selection) -> Result<()> {
        ensure!(
            !selection.run.trim().is_empty() && self.runs.insert(selection.run.clone()),
            "missing or reused selected run: {:?}",
            selection.run
        );
        ensure!(
            selection.transport == "af-vsock-3lane-v1",
            "wrong native transport"
        );
        selection.boot.validate()?;
        self.proof(&selection.proof)?;
        if selection.argv.is_empty() {
            ensure!(
                selection.descriptor_hashes.is_none(),
                "descriptor hashes without a QEMU launch"
            );
        } else {
            check_argv(self.arch, &selection.run, &selection.argv)?;
            let fds = selection
                .descriptor_hashes
                .as_ref()
                .context("missing QEMU descriptor hashes")?;
            ensure!(
                fds.kernel_sha256 == selection.boot.kernel_sha256
                    && fds.initrd_sha256 == selection.boot.combined_initrd_sha256,
                "QEMU descriptors do not match the locked kernel and composed initrd"
            );
        }
        Ok(())
    }

    fn guest(&mut self, guest: &Guest, selection: &Selection, release: &str) -> Result<()> {
        self.proof(&guest.proof)?;
        ensure!(!selection.argv.is_empty(), "missing native QEMU argv");
        ensure!(
            guest.run == selection.run && guest.release == release && guest.sequence > 0,
            "guest marker does not match selected run {} / locked release {release:?}: {:?} / {:?}",
            selection.run,
            guest.run,
            guest.release
        );
        ensure!(
            guest.root_assembled && guest.telemetry_samples > 0,
            "missing RPM root or telemetry"
        );
        Ok(())
    }

    pub(super) fn success(
        &mut self,
        success: &Success,
        policy: Policy,
        resolved: Option<&Rpm>,
        source: Option<&Rpm>,
        boot: &Boot,
        release: &str,
    ) -> Result<()> {
        let attempt = &success.attempt;
        self.attempt(attempt)?;
        candidate(attempt, policy, resolved)?;
        let selection = selected(&attempt.selections, source, boot)?;
        self.guest(&success.guest, selection, release)?;
        let finished = final_settlement(attempt.id, &attempt.ledger, Outcome::Succeeded, None)?;
        ensure!(
            lanes(&attempt.authenticated_lanes)?.len() == 3
                && attempt.ready
                && attempt.started
                && attempt.log_bytes > 0
                && success.guest.sequence < finished.sequence,
            "expected authenticated control/log/artifact lanes and a logged, started build before finish"
        );
        rpm_products(&attempt.packages)
    }

    fn installed(&mut self, label: &str, case: &Success, release: &str) -> Result<()> {
        let receipt = PathBuf::from(format!("http/{label}-install.sha256"));
        let transcript = PathBuf::from(format!("http/{label}-install.txt"));
        self.proof(&receipt)?;
        self.proof(&transcript)?;
        let receipt = fs::read_to_string(self.root.join(receipt))?;
        let fields: Vec<_> = receipt.split_whitespace().collect();
        let [sha256, name] = fields.as_slice() else {
            anyhow::bail!("{label}: invalid RPM checksum receipt");
        };
        ensure!(
            case.attempt
                .packages
                .iter()
                .any(|rpm| rpm.name == *name && rpm.sha256 == *sha256),
            "{label}: installed RPM was not exported by this attempt"
        );
        let output = fs::read_to_string(self.root.join(transcript))?;
        ensure!(
            output
                .lines()
                .any(|line| line.strip_prefix("installed release=") == Some(release)),
            "{label}: installed RPM did not contain the locked kernel release"
        );
        Ok(())
    }

    fn project_failure(
        &mut self,
        failure: &Failure,
        rpm: &Rpm,
        boot: Option<&Boot>,
        kind: FailureKind,
        worker: &str,
    ) -> Result<()> {
        let attempt = &failure.attempt;
        self.attempt(attempt)?;
        self.proof(&failure.proof)?;
        candidate(attempt, Policy::ProjectFirst, Some(rpm))?;
        ensure!(
            attempt.worker == worker,
            "failure escaped the worker whose slot is being tested"
        );
        let lanes = lanes(&attempt.authenticated_lanes)?.len();
        match kind {
            FailureKind::BadPackage => ensure!(
                attempt.selections.is_empty() && lanes == 0 && !failure.qemu_exit_before_ready,
                "malformed input unexpectedly selected or launched a kernel"
            ),
            FailureKind::MissingVsock => {
                ensure!(lanes == 0, "missing-vsock guest authenticated a lane")
            }
            FailureKind::IncompleteHandshake => ensure!(
                (1..3).contains(&lanes),
                "incomplete handshake needs a proper subset of the three lanes"
            ),
            FailureKind::EarlyExit => ensure!(
                lanes < 3 && failure.qemu_exit_before_ready,
                "missing QEMU exit before readiness"
            ),
        }
        let stage = if let Some(boot) = boot {
            let selection = selected(&attempt.selections, Some(rpm), boot)?;
            ensure!(
                !selection.argv.is_empty(),
                "missing failed VM's native QEMU argv"
            );
            Stage::Handshake
        } else {
            Stage::Input
        };
        final_settlement(attempt.id, &attempt.ledger, Outcome::Failed, Some(stage))?;
        ensure!(
            !attempt.ready
                && !attempt.started
                && attempt.packages.is_empty()
                && attempt.ledger.training_samples == 0
                && attempt.log_bytes > 0,
            "project boot failure must publish diagnostics only, with no start, RPMs or sizing training"
        );
        Ok(())
    }

    fn local(&mut self, local: &Local, candidate: &Rpm, lock: &FixedLock) -> Result<()> {
        ensure!(
            local.policy == Policy::LocalFixed && &local.resolved == candidate,
            "local control must be fixed despite the locked project candidate"
        );
        let selection = selected(&local.selections, None, &lock.boot)?;
        self.selection(selection)?;
        self.guest(&local.guest, selection, &lock.guest_release)?;
        ensure!(
            lanes(&local.authenticated_lanes)?.len() == 3 && local.log_bytes > 0,
            "local RPM build missing lanes or log"
        );
        rpm_products(&local.packages)
    }

    fn fixed_control(&mut self, attempt: &ServerAttempt, fixed: &FixedLock) -> Result<()> {
        self.attempt(attempt)?;
        ensure!(
            attempt.policy == Policy::PinnedOnly,
            "expected the pinned-only control pool"
        );
        let selection = selected(&attempt.selections, None, &fixed.boot)?;
        ensure!(
            !selection.argv.is_empty(),
            "control did not launch native KVM"
        );
        Ok(())
    }

    fn build_budget(
        &mut self,
        boundary: &BuildBoundary,
        limit: u64,
        project: Option<&ProjectLock>,
        fixed: &FixedLock,
    ) -> Result<()> {
        let BudgetBoundary { within, over } = boundary;
        self.proof(&within.proof)?;
        self.proof(&over.proof)?;
        ensure!(
            limit > 0
                && within.effective_limit == limit
                && over.effective_limit == limit
                && (1..=limit).contains(&within.requested)
                && over.requested > limit,
            "expected positive requests on both sides of the locked effective limit {limit}"
        );
        let rejected = &over.run.attempt;
        let stage = if let Some(project) = project {
            self.success(
                &within.run,
                Policy::ProjectFirst,
                Some(&project.rpm),
                Some(&project.rpm),
                &project.boot,
                &project.guest_release,
            )?;
            self.attempt(rejected)?;
            candidate(rejected, Policy::ProjectFirst, Some(&project.rpm))?;
            ensure!(
                rejected.selections.is_empty() && !rejected.started && !rejected.ready,
                "over-budget project boot launched"
            );
            Some(Stage::Input)
        } else {
            self.success(
                &within.run,
                Policy::PinnedOnly,
                None,
                None,
                &fixed.boot,
                &fixed.guest_release,
            )?;
            self.fixed_control(rejected, fixed)?;
            None
        };
        final_settlement(rejected.id, &rejected.ledger, Outcome::Failed, stage)?;
        ensure!(
            over.run.rejected_at_limit && rejected.packages.is_empty(),
            "expected rejection at the locked limit with no RPMs"
        );
        Ok(())
    }

    fn memory_budget(
        &mut self,
        boundary: &BudgetBoundary<AdmittedMemory, RejectedMemory>,
        lock: &MemoryLimit,
        fixed: &FixedLock,
    ) -> Result<()> {
        let BudgetBoundary { within, over } = boundary;
        let advertised = lock.advertised()?;
        for admission in [&within.admission, &over.admission] {
            self.proof(&admission.proof)?;
            ensure!(
                admission.available_bytes == lock.available_bytes
                    && admission.advertised_bytes == advertised,
                "advertised memory did not deduct the locked VM overhead and guest reserve"
            );
        }
        let requested = within.admission.requested_bytes;
        ensure!(
            (1..=advertised).contains(&requested)
                && requested.checked_add(lock.guest_reserved_bytes) == Some(within.vm_memory_bytes)
                && within.vm_memory_bytes.checked_add(lock.vm_overhead_bytes)
                    == Some(within.cgroup_memory_bytes),
            "in-budget memory grant did not preserve the locked guest reserve and host overhead"
        );
        self.success(
            &within.success,
            Policy::PinnedOnly,
            None,
            None,
            &fixed.boot,
            &fixed.guest_release,
        )?;
        let selection = &within.success.attempt.selections[0];
        let qemu_mib: u64 = unique_value(&selection.argv, "-m")?
            .strip_suffix('M')
            .context("expected QEMU memory in MiB")?
            .parse()?;
        ensure!(
            qemu_mib.checked_mul(1 << 20) == Some(within.vm_memory_bytes),
            "observed VM allocation differs from QEMU argv"
        );
        ensure!(
            over.admission.requested_bytes > advertised
                && over.admission.requested_bytes <= lock.available_bytes - lock.vm_overhead_bytes,
            "over-budget memory request must exceed advertised memory but fit without the guest reserve"
        );
        let ledger = &over.ledger;
        self.proof(&ledger.proof)?;
        ensure!(
            over.job_id > 0
                && self.jobs.insert(over.job_id)
                && over.scanned_sequence > 0
                && over.observed_sequence > over.scanned_sequence
                && over.state == "scheduled"
                && ledger.assignments.is_empty()
                && ledger.finishes.is_empty()
                && ledger.requeues == 0
                && ledger.badhost_records == 0
                && ledger.sizing_retries == 0
                && ledger.training_samples == 0,
            "over-budget memory job must stay unassigned and scheduled after a dispatch scan"
        );
        Ok(())
    }

    fn controls(&mut self, expected: &Expected, observed: &Observed) -> Result<()> {
        let host = &observed.host_fault;
        self.attempt(&host.attempt).context("host_fault")?;
        self.proof(&host.proof)
            .with_context(|| format!("independent host evidence for {:?}", host.fault))?;
        let ledger = &host.attempt.ledger;
        ensure!(
            ledger.assignments.as_slice() == [host.attempt.id]
                && ledger.finishes.is_empty()
                && ledger.requeues == 1
                && ledger.badhost_records == 1
                && ledger.sizing_retries == 0
                && host.attempt.packages.is_empty(),
            "host_fault: expected one host penalty and requeue, before reassignment, with no RPM or sizing retry"
        );
        let result = &host.result;
        ensure!(
            result.id == host.attempt.id
                && result.outcome == Outcome::Badhost
                && result.boot_failure.is_none()
                && result.sequence > 0,
            "host_fault: independent host fault was misclassified: {result:?}"
        );
        let recipe = &observed.recipe_failure;
        self.fixed_control(&recipe.attempt, &expected.fixed)
            .context("recipe_failure")?;
        self.proof(&recipe.proof)?;
        final_settlement(
            recipe.attempt.id,
            &recipe.attempt.ledger,
            Outcome::Failed,
            None,
        )
        .context("recipe_failure")?;
        ensure!(
            recipe.attempt.ready
                && recipe.attempt.started
                && recipe.exit_code != 0
                && recipe.attempt.packages.is_empty()
                && recipe.attempt.log_bytes > 0,
            "recipe_failure: expected a logged, nonzero post-Start recipe exit and no RPMs"
        );

        let oom = &observed.oom;
        self.fixed_control(&oom.attempt, &expected.fixed)
            .context("oom")?;
        self.proof(&oom.proof)?;
        final_settlement(oom.attempt.id, &oom.attempt.ledger, Outcome::Failed, None)
            .context("oom")?;
        ensure!(
            oom.accepted_oom_kills > 0
                && oom
                    .host_oom_kills_after
                    .checked_sub(oom.host_oom_kills_before)
                    == Some(oom.accepted_oom_kills)
                && oom.attempt.packages.is_empty(),
            "oom: accepted OOM count lacks matching positive host memory.events delta"
        );

        let cancel = &observed.cancel;
        self.fixed_control(&cancel.attempt, &expected.fixed)
            .context("cancel")?;
        self.proof(&cancel.proof)?;
        let finish = final_settlement(
            cancel.attempt.id,
            &cancel.attempt.ledger,
            Outcome::Failed,
            None,
        )
        .context("cancel")?;
        ensure!(
            cancel.attempt.started
                && cancel.requested_sequence > 0
                && cancel.requested_sequence < finish.sequence
                && !cancel.late_success_accepted
                && cancel.attempt.packages.is_empty(),
            "cancel: missing cancellation before finish or observed late successful publication"
        );

        for (name, limit, budget, project) in [
            (
                "input_bytes",
                expected.budgets.input_bytes,
                &observed.budgets.input_bytes,
                Some(&expected.project_b),
            ),
            (
                "filesystem_bytes",
                expected.budgets.filesystem_bytes,
                &observed.budgets.filesystem_bytes,
                None,
            ),
            (
                "output_bytes",
                expected.budgets.output_bytes,
                &observed.budgets.output_bytes,
                None,
            ),
            (
                "output_files",
                expected.budgets.output_files,
                &observed.budgets.output_files,
                None,
            ),
        ] {
            self.build_budget(budget, limit, project, &expected.fixed)
                .with_context(|| format!("budgets.{name}"))?;
        }
        self.memory_budget(
            &observed.budgets.memory,
            &expected.budgets.memory,
            &expected.fixed,
        )
        .context("budgets.memory")?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum FailureKind {
    BadPackage,
    MissingVsock,
    IncompleteHandshake,
    EarlyExit,
}

fn check_a_marker(
    expected: &ProjectLock,
    a: &Success,
    b: &Success,
    marker: &Running,
) -> Result<()> {
    let finished = final_settlement(a.attempt.id, &a.attempt.ledger, Outcome::Succeeded, None)?;
    ensure!(
        a.attempt.worker == b.attempt.worker && a.attempt.slot != b.attempt.slot,
        "A/B must overlap on different slots of the same worker"
    );
    ensure!(
        marker.id == a.attempt.id
            && marker.run == a.guest.run
            && marker.still_running
            && a.guest.sequence < b.guest.sequence
            && b.guest.sequence < marker.sequence
            && marker.sequence < finished.sequence,
        "missing still-running A marker after B entered the guest and before A finished"
    );
    ensure!(
        marker.boot == expected.boot && marker.guest_release == expected.guest_release,
        "still-running A did not retain the locked A boot and guest release"
    );
    Ok(())
}

fn validate(
    root: &Path,
    expected: &Expected,
    observed: &Observed,
    release_summary: &ReleaseSummary,
) -> Result<()> {
    ensure!(
        expected.version != 1 && observed.version != 1,
        "evidence version 1 (RFC-0008) is no longer supported; migrate to RFC-0009 version 2"
    );
    ensure!(
        expected.version == 2 && observed.version == 2,
        "expected evidence version 2, got expected={} observed={}",
        expected.version,
        observed.version
    );
    ensure!(
        expected.arch == observed.arch,
        "lock and observed architecture disagree"
    );
    expected.release.validate(expected.arch, release_summary)?;
    ensure!(
        observed.worker_slots >= 2,
        "multi-slot pool was not observed"
    );
    let a = &expected.project_a;
    let b = &expected.project_b;
    let fixed = &expected.fixed;
    let rotated = &expected.root_rotation;
    ensure!(
        a.rpm.nevra == b.rpm.nevra
            && a.rpm.repository == b.rpm.repository
            && a.rpm.sha256 != b.rpm.sha256
            && a.boot.kernel_sha256 != b.boot.kernel_sha256
            && a.boot.composition_sha256 != b.boot.composition_sha256
            && a.guest_release != b.guest_release,
        "A/B lock must retain origin and NEVRA but distinguish the input object, kernel, composition and guest release"
    );
    ensure!(
        fixed.boot.composition_sha256 != rotated.boot.composition_sha256,
        "root rotation requires a new fixed boot composition"
    );
    for release in [
        &a.guest_release,
        &b.guest_release,
        &fixed.guest_release,
        &rotated.guest_release,
    ] {
        ensure!(
            !release.is_empty() && !release.chars().any(char::is_whitespace),
            "missing or invalid locked uname -r: {release:?}"
        );
    }
    let mut object_hashes = HashSet::new();
    for rpm in [
        &a.rpm,
        &b.rpm,
        &expected.bad_package.rpm,
        &expected.missing_vsock.rpm,
        &expected.incomplete_handshake.rpm,
        &expected.early_exit.rpm,
    ] {
        rpm.validate()?;
        ensure!(
            object_hashes.insert(&rpm.sha256),
            "a project RPM object is not unique in the lock"
        );
    }
    for boot in [
        &a.boot,
        &b.boot,
        &fixed.boot,
        &expected.explicit_pair,
        &rotated.boot,
        &expected.missing_vsock.boot,
        &expected.incomplete_handshake.boot,
        &expected.early_exit.boot,
    ] {
        boot.validate()?;
    }
    let mut verifier = Validator {
        root,
        arch: observed.arch,
        proofs: HashSet::new(),
        jobs: HashSet::new(),
        runs: HashSet::new(),
    };
    verifier.proof(&observed.pool_proof)?;
    validate_install(
        &mut verifier,
        &observed.install,
        &expected.release,
        &fixed.boot,
    )
    .context("install")?;
    ensure!(
        a.boot.overlay_sha256 == observed.install.runner.sha256
            && b.boot.overlay_sha256 == observed.install.runner.sha256,
        "project_a and project_b overlay_sha256 must match installed runner"
    );
    validate_discovery(&mut verifier, &observed.discovery, &expected.explicit_pair)
        .context("discovery")?;
    for (name, case, lock) in [
        ("project_a", &observed.project_a, a),
        ("project_b", &observed.project_b, b),
    ] {
        verifier
            .success(
                case,
                Policy::ProjectFirst,
                Some(&lock.rpm),
                Some(&lock.rpm),
                &lock.boot,
                &lock.guest_release,
            )
            .with_context(|| name.to_owned())?;
        verifier.installed(name, case, &lock.guest_release)?;
    }
    let replaced = &observed.project_rpm_replaced;
    verifier.proof(&replaced.proof)?;
    ensure!(
        replaced.previous_sha256 == a.rpm.sha256
            && replaced.published_sha256 == b.rpm.sha256
            && observed.project_a.guest.sequence < replaced.sequence
            && replaced.sequence < observed.project_b.guest.sequence,
        "locked RPM replacement must take place between A and B's first guest markers"
    );
    verifier.proof(&observed.project_a_running.proof)?;
    check_a_marker(
        a,
        &observed.project_a,
        &observed.project_b,
        &observed.project_a_running,
    )
    .context("project_a_running")?;
    verifier
        .success(
            &observed.fallback,
            Policy::ProjectFirst,
            None,
            None,
            &fixed.boot,
            &fixed.guest_release,
        )
        .context("fallback")?;
    verifier
        .success(
            &observed.pinned,
            Policy::PinnedOnly,
            Some(&b.rpm),
            None,
            &fixed.boot,
            &fixed.guest_release,
        )
        .context("pinned")?;
    verifier
        .local(&observed.local, &b.rpm, fixed)
        .context("local")?;

    let worker = &observed.project_a.attempt.worker;
    for (name, case, rpm, boot, kind, recovery) in [
        (
            "bad_package",
            &observed.bad_package,
            &expected.bad_package.rpm,
            None,
            FailureKind::BadPackage,
            &observed.recovery.bad_package,
        ),
        (
            "missing_vsock",
            &observed.missing_vsock,
            &expected.missing_vsock.rpm,
            Some(&expected.missing_vsock.boot),
            FailureKind::MissingVsock,
            &observed.recovery.missing_vsock,
        ),
        (
            "incomplete_handshake",
            &observed.incomplete_handshake,
            &expected.incomplete_handshake.rpm,
            Some(&expected.incomplete_handshake.boot),
            FailureKind::IncompleteHandshake,
            &observed.recovery.incomplete_handshake,
        ),
        (
            "early_exit",
            &observed.early_exit,
            &expected.early_exit.rpm,
            Some(&expected.early_exit.boot),
            FailureKind::EarlyExit,
            &observed.recovery.early_exit,
        ),
    ] {
        verifier
            .project_failure(case, rpm, boot, kind, worker)
            .with_context(|| name.to_owned())?;
        ensure!(
            case.attempt.ledger.finishes[0].sequence < recovery.guest.sequence
                && &recovery.attempt.worker == worker
                && recovery.attempt.slot == case.attempt.slot,
            "recovery must run on the same worker and slot after {name} settled"
        );
        verifier
            .success(
                recovery,
                Policy::ProjectFirst,
                Some(&b.rpm),
                Some(&b.rpm),
                &b.boot,
                &b.guest_release,
            )
            .with_context(|| format!("recovery after {name}"))?;
    }

    let driver_modes: HashSet<_> = [
        &observed.project_a.guest,
        &observed.project_b.guest,
        &observed.fallback.guest,
        &observed.pinned.guest,
        &observed.local.guest,
    ]
    .into_iter()
    .flat_map(|guest| {
        let drivers = &guest.drivers;
        [
            drivers.virtio_pci,
            drivers.virtio_blk,
            drivers.vsock,
            drivers.ext4,
        ]
    })
    .collect();
    ensure!(
        driver_modes.len() == 2,
        "no evidence of both built-in and module driver paths"
    );

    validate_fixed_rotation(
        &mut verifier,
        &observed.fixed_rotation,
        worker,
        &fixed.boot,
        rotated,
    )
    .context("fixed_rotation")?;
    validate_reconnect(&mut verifier, &observed.reconnect, worker, b).context("reconnect")?;

    verifier.controls(expected, observed)?;
    let rotation = &observed.root_rotation;
    verifier.proof(&rotation.proof)?;
    verifier
        .local(&rotation.rotated, &b.rpm, rotated)
        .context("root_rotation")?;
    ensure!(
        !rotation.initial_key.trim().is_empty()
            && !rotation.rotated_key.trim().is_empty()
            && rotation.initial_key == rotation.same_pair_key
            && rotation.same_pair_reused
            && rotation.initial_key != rotation.rotated_key
            && !rotation.rotated_reused
            && observed.local.guest.sequence < rotation.rotated.guest.sequence,
        "root_rotation: identical composition must reuse the root; changed composition must not"
    );
    Ok(())
}

fn read_json<T: DeserializeOwned>(dir: &Path, name: &str) -> Result<T> {
    let path = dir.join(name);
    let input =
        fs::read(&path).with_context(|| format!("missing evidence file {}", path.display()))?;
    serde_json::from_slice(&input)
        .with_context(|| format!("invalid evidence file {}", path.display()))
}

#[test]
#[ignore = "requires captured evidence from an authorized native KVM pool"]
fn live_pool_evidence() -> Result<()> {
    let root = PathBuf::from(env::var_os("OBSR_QA_KVM_EVIDENCE").context(
        "set OBSR_QA_KVM_EVIDENCE to the case directory containing expected.json, observed.json, and release.json",
    )?);
    let root = root.canonicalize().context("open the KVM case directory")?;
    let expected = read_json(&root, "expected.json")?;
    let observed = read_json(&root, "observed.json")?;
    let release_summary: ReleaseSummary = read_json(&root, "release.json")?;
    validate(&root, &expected, &observed, &release_summary)
}

#[cfg(test)]
mod tests {
    use super::{
        Arch, AttemptId, Boot, Budgets, Descriptors, Ledger, Limits, Outcome, Selection,
        ServerAttempt, Settlement, Source, Stage, Validator, check_argv, final_settlement,
        read_json, selected,
    };
    use serde_json::{Value, json};
    use std::{collections::HashSet, fs};

    fn boot(kernel: char, initrd: char) -> Boot {
        let digest = |byte: char| byte.to_string().repeat(64);
        Boot {
            kernel_sha256: digest(kernel),
            initrd_sha256: digest(initrd),
            combined_initrd_sha256: digest('f'),
            overlay_sha256: digest('c'),
            profile_sha256: digest('d'),
            composition_sha256: digest('e'),
        }
    }

    fn attempt_json() -> Value {
        json!({
            "id": {"job_id": 13, "attempt": 1, "lease_id": 42},
            "worker": "worker-a", "slot": 0, "policy": "pinned-only",
            "selections": [], "authenticated_lanes": [], "ready": false,
            "started": false, "log_bytes": 0, "packages": [],
            "ledger": {
                "assignments": [], "finishes": [], "requeues": 0,
                "badhost_records": 0, "sizing_retries": 0, "training_samples": 0, "proof": "pg"
            },
            "cleanup": {
                "qemu_processes": 0, "helper_processes": 0, "open_boot_fds": 0,
                "transient_paths": 0, "slot_released": true, "proof": "cleanup"
            }
        })
    }

    #[test]
    fn rejects_selection_from_another_lease_of_the_same_job() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        for proof in ["pg", "cleanup", "argv"] {
            fs::write(root.join(proof), "capture")?;
        }
        let mut attempt: ServerAttempt = serde_json::from_value(attempt_json())?;
        attempt.ledger.assignments.push(attempt.id);
        for (run, matches) in [("13.1.42", true), ("13.1.43", false)] {
            let boot = boot('a', 'b');
            attempt.selections = vec![Selection {
                run: run.into(),
                source: Source::Fixed,
                rpm: None,
                argv: native_argv(run),
                descriptor_hashes: Some(Descriptors {
                    kernel_sha256: boot.kernel_sha256.clone(),
                    initrd_sha256: boot.combined_initrd_sha256.clone(),
                }),
                boot,
                transport: "af-vsock-3lane-v1".into(),
                proof: "argv".into(),
            }];
            let mut verifier = Validator {
                root: &root,
                arch: Arch::Aarch64,
                proofs: HashSet::new(),
                jobs: HashSet::new(),
                runs: HashSet::new(),
            };
            let result = verifier.attempt(&attempt);
            if matches {
                result?;
            } else {
                let error = result.expect_err("boot came from a different lease");
                assert!(error.to_string().contains("does not match attempt 13.1.42"));
            }
        }
        Ok(())
    }

    #[test]
    fn budget_projection_requires_memory_reserve_and_both_sides() -> anyhow::Result<()> {
        let attempt = attempt_json();
        let ledger = &attempt["ledger"];
        let success = json!({
            "attempt": attempt,
            "guest": {
                "run":"13.1.42", "release":"test", "sequence":1, "root_assembled":true,
                "telemetry_samples":1, "proof":"guest",
                "drivers":{"virtio_pci":"builtin","virtio_blk":"builtin","vsock":"builtin","ext4":"builtin"}
            }
        });
        let limits = json!({
            "input_bytes": 32, "filesystem_bytes": 32, "output_bytes": 32, "output_files": 32,
            "memory": {"available_bytes": 128, "vm_overhead_bytes": 16, "guest_reserved_bytes": 32}
        });
        let lock: Limits = serde_json::from_value(limits.clone())?;
        assert_eq!(lock.memory.advertised()?, 80);
        let mut missing_reserve = limits;
        missing_reserve["memory"]
            .as_object_mut()
            .unwrap()
            .remove("guest_reserved_bytes");
        let error = serde_json::from_value::<Limits>(missing_reserve)
            .expect_err("guest reserve is required");
        assert!(
            error
                .to_string()
                .contains("missing field `guest_reserved_bytes`")
        );

        let pair = json!({
            "within": {"run": success, "effective_limit":32, "requested":32, "proof":"within"},
            "over": {"run":{"attempt":attempt,"rejected_at_limit":true},
                     "effective_limit":32, "requested":33, "proof":"over"}
        });
        let budget = json!({
            "input_bytes": pair, "filesystem_bytes": pair, "output_bytes": pair, "output_files": pair,
            "memory": {
                "within": {
                    "admission":{"available_bytes":128,"advertised_bytes":80,"requested_bytes":80,"proof":"mem-within"},
                    "success":success, "vm_memory_bytes":112, "cgroup_memory_bytes":128
                },
                "over": {
                    "admission":{"available_bytes":128,"advertised_bytes":80,"requested_bytes":81,"proof":"mem-over"},
                    "job_id":14, "scanned_sequence":2, "observed_sequence":3, "state":"scheduled", "ledger":ledger
                }
            }
        });
        serde_json::from_value::<Budgets>(budget.clone())?;
        let mut missing_memory = budget.clone();
        missing_memory.as_object_mut().unwrap().remove("memory");
        let error =
            serde_json::from_value::<Budgets>(missing_memory).expect_err("missing memory boundary");
        assert!(error.to_string().contains("missing field `memory`"));
        for axis in [
            "input_bytes",
            "memory",
            "filesystem_bytes",
            "output_bytes",
            "output_files",
        ] {
            for side in ["within", "over"] {
                let mut incomplete = budget.clone();
                incomplete[axis].as_object_mut().unwrap().remove(side);
                let error = serde_json::from_value::<Budgets>(incomplete)
                    .expect_err("missing budget observation");
                assert!(
                    error
                        .to_string()
                        .contains(&format!("missing field `{side}`")),
                    "{axis}: {error}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_cross_swapped_kernel_and_initrd() {
        let selection = |kernel, initrd| Selection {
            run: "guest-a".into(),
            source: Source::Fixed,
            rpm: None,
            boot: boot(kernel, initrd),
            transport: "af-vsock-3lane-v1".into(),
            argv: Vec::new(),
            descriptor_hashes: None,
            proof: "argv-a".into(),
        };
        assert!(selected(&[selection('a', 'b')], None, &boot('a', 'b')).is_ok());
        let wrong = [selection('b', 'a')];
        let error = selected(&wrong, None, &boot('a', 'b')).expect_err("cross-swapped hashes");
        assert!(error.to_string().contains("boot hashes"), "{error:#}");
    }

    #[test]
    fn repeated_terminal_event_is_not_an_idempotent_replay() {
        let id = AttemptId {
            job_id: 13,
            attempt: 1,
            lease_id: 42,
        };
        let finish = || Settlement {
            id,
            outcome: Outcome::Failed,
            boot_failure: Some(Stage::Handshake),
            sequence: 1,
        };
        let mut ledger = Ledger {
            assignments: vec![id],
            finishes: vec![finish()],
            requeues: 0,
            badhost_records: 0,
            sizing_retries: 0,
            training_samples: 0,
            proof: "pg".into(),
        };
        assert!(final_settlement(id, &ledger, Outcome::Failed, Some(Stage::Handshake)).is_ok());
        ledger.finishes.push(finish());
        let error = final_settlement(id, &ledger, Outcome::Failed, Some(Stage::Handshake))
            .expect_err("second durable finish");
        assert!(error.to_string().contains("got 2"), "{error:#}");
    }

    #[test]
    fn reports_missing_observation_and_raw_capture() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let error = read_json::<super::Observed>(&root, "observed.json")
            .expect_err("operator omitted observations");
        assert!(
            error.to_string().contains("missing evidence file"),
            "{error:#}"
        );
        fs::write(
            root.join("observed.json"),
            r#"{"version":2,"arch":"aarch64"}"#,
        )?;
        let error = read_json::<super::Observed>(&root, "observed.json")
            .expect_err("incomplete observation");
        assert!(format!("{error:#}").contains("missing field"), "{error:#}");
        let mut verifier = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        let error = verifier
            .proof("captures/guest".as_ref())
            .expect_err("no raw guest proof");
        assert!(error.to_string().contains("missing raw proof"), "{error:#}");
        Ok(())
    }

    fn native_argv(run: &str) -> Vec<String> {
        let append =
            format!("rdinit=/obsr/runner console=ttyAMA0 obsr.run={run} obsr.vsock=50,51,52");
        [
            "/usr/bin/qemu-system-aarch64",
            "-machine",
            "virt,gic-version=host",
            "-accel",
            "kvm",
            "-cpu",
            "host",
            "-kernel",
            "/proc/self/fd/11",
            "-initrd",
            "/proc/self/fd/12",
            "-append",
            &append,
            "-device",
            "vhost-vsock-pci,guest-cid=17",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn native_argv_rejects_hidden_firmware_and_accelerator_changes() {
        let mut argv = native_argv("qa");
        assert!(check_argv(Arch::Aarch64, "qa", &argv).is_ok());
        for (flag, value) in [
            ("-blockdev", r#"{"driver":"pflash"}"#),
            ("-accel", "tcg"),
            ("-bios", "/tmp/boot.fd"),
        ] {
            argv.extend([flag.to_owned(), value.to_owned()]);
            assert!(
                check_argv(Arch::Aarch64, "qa", &argv).is_err(),
                "accepted {flag} {value}"
            );
            argv.truncate(argv.len() - 2);
        }
    }

    fn installed_file(path: &str, digest: &str, mode: u32) -> Value {
        json!({
            "path": path,
            "sha256": digest,
            "uid": 0,
            "gid": 0,
            "mode": mode,
            "ancestors_root_only_writable": true,
        })
    }

    fn valid_release_lock() -> super::ReleaseLock {
        super::ReleaseLock {
            version: "0.1.0".into(),
            tag: "v0.1.0".into(),
            commit: "a".repeat(40),
            repo: "kailiu42/obsr".into(),
            worker_archive_sha256: "1".repeat(64),
            osc_archive_sha256: "2".repeat(64),
            runner_archive_sha256: "3".repeat(64),
            worker_binary_sha256: "4".repeat(64),
            osc_binary_sha256: "5".repeat(64),
            runner_cpio_sha256: "c".repeat(64),
        }
    }

    #[test]
    fn pool_release_lock_rejects_extra_and_wrong_arch_packages() -> anyhow::Result<()> {
        use super::super::release::{PackageRecord, ReleaseSummary};
        use anyhow::Context as _;

        let lock = valid_release_lock();
        let mut summary = ReleaseSummary {
            version: lock.version.clone(),
            tag: lock.tag.clone(),
            commit: lock.commit.clone(),
            repo: lock.repo.clone(),
            checksums_sha256: "0".repeat(64),
            packages: [
                ("obsr-worker", "1", "bin/obsr-worker", "4"),
                ("obsr-osc", "2", "bin/osc", "5"),
                ("obsr-native-runner", "3", "native-runner.cpio", "c"),
            ]
            .into_iter()
            .map(|(package, archive_digest, file, file_digest)| {
                (
                    format!("{package}-0.1.0-x86_64.tar.gz"),
                    PackageRecord {
                        name: package.into(),
                        arch: "x86_64".into(),
                        archive_sha256: archive_digest.repeat(64),
                        files: [(file.into(), file_digest.repeat(64))].into(),
                    },
                )
            })
            .collect(),
        };
        lock.validate(Arch::X86_64, &summary)?;
        let err = lock
            .validate(Arch::Aarch64, &summary)
            .expect_err("ARM pool evidence");
        assert!(err.to_string().contains("requires x86_64"), "{err:#}");

        let worker = "obsr-worker-0.1.0-x86_64.tar.gz";
        let arm_worker = "obsr-worker-0.1.0-aarch64.tar.gz";
        let mut arm = summary
            .packages
            .get(worker)
            .context("worker fixture")?
            .clone();
        arm.arch = "aarch64".into();
        summary.packages.insert(arm_worker.into(), arm.clone());
        let err = lock
            .validate(Arch::X86_64, &summary)
            .expect_err("extra ARM archive");
        assert!(
            err.to_string().contains("exactly 3 x86_64 packages"),
            "{err:#}"
        );

        summary.packages.remove(worker);
        let err = lock
            .validate(Arch::X86_64, &summary)
            .expect_err("ARM substitute for worker archive");
        assert!(err.to_string().contains("missing package"), "{err:#}");

        summary.packages.remove(arm_worker);
        summary.packages.insert(worker.into(), arm);
        let err = lock
            .validate(Arch::X86_64, &summary)
            .expect_err("ARM worker metadata at x86_64 archive name");
        assert!(err.to_string().contains("architecture mismatch"), "{err:#}");
        Ok(())
    }

    #[test]
    fn install_validation_enforces_paths_permissions_minimal_yaml_and_defaults()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        fs::write(root.join("install.log"), "ok")?;
        let release = valid_release_lock();
        let fixed = boot('a', 'b');
        let base_install = json!({
            "worker_binary": installed_file("/usr/bin/obsr-worker", &"4".repeat(64), 0o755),
            "runner": installed_file("/usr/lib/obsr/native-runner.cpio", &"c".repeat(64), 0o644),
            "osc_binary": installed_file("/usr/local/bin/osc", &"5".repeat(64), 0o755),
            "boot_kernel": installed_file("/boot/kernel.obs.guest", &"a".repeat(64), 0o644),
            "boot_initrd": installed_file("/boot/initrd.obs.guest", &"b".repeat(64), 0o644),
            "worker_pool": "staging-primary",
            "native_kvm_keys": ["trusted_pool"],
            "policy_value": null,
            "trusted_pool_value": "staging-primary",
            "legacy_signing_paths_present": false,
            "forbidden_env_vars_present": [],
            "advertised_default_budgets": {
                "input_mib": 4096,
                "output_mib": 2048,
                "filesystem_mib": 1024,
                "guest_reserved_mib": 512,
                "max_output_files": 4096
            },
            "proof": "install.log"
        });

        let parsed: super::Install = serde_json::from_value(base_install.clone())?;
        let mut verifier = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        super::validate_install(&mut verifier, &parsed, &release, &fixed)?;

        // Group-writable runner must be rejected.
        let mut bad = base_install.clone();
        bad["runner"]["mode"] = json!(0o664);
        let parsed: super::Install = serde_json::from_value(bad)?;
        let mut v = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        assert!(super::validate_install(&mut v, &parsed, &release, &fixed).is_err());

        // Non-minimal YAML keys or forbidden env vars or wrong budgets must be rejected.
        for (label, mutate) in [
            (
                "extra key",
                Box::new(|v: &mut Value| v["native_kvm_keys"] = json!(["trusted_pool", "runner"]))
                    as Box<dyn Fn(&mut Value)>,
            ),
            (
                "legacy paths",
                Box::new(|v: &mut Value| v["legacy_signing_paths_present"] = json!(true)),
            ),
            (
                "forbidden env",
                Box::new(|v: &mut Value| v["forbidden_env_vars_present"] = json!(["TOOL_ROOT"])),
            ),
            (
                "wrong default budget",
                Box::new(|v: &mut Value| {
                    v["advertised_default_budgets"]["input_mib"] = json!(1024)
                }),
            ),
        ] {
            let mut bad = base_install.clone();
            mutate(&mut bad);
            let parsed: super::Install = serde_json::from_value(bad)?;
            let mut v = Validator {
                root: &root,
                arch: Arch::Aarch64,
                proofs: HashSet::new(),
                jobs: HashSet::new(),
                runs: HashSet::new(),
            };
            assert!(
                super::validate_install(&mut v, &parsed, &release, &fixed).is_err(),
                "expected install rejection for {label}"
            );
        }
        Ok(())
    }

    #[test]
    fn discovery_validation_rejects_generic_fallback_and_secret_echo() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        for p in ["g", "h", "s", "w", "l", "e", "e-sel"] {
            fs::write(root.join(p), "capture")?;
        }
        let explicit_boot = boot('1', '2');
        let rej = |proof: &str| {
            json!({
                "ready": false,
                "exit_code": 1,
                "fallback_attempted": false,
                "error_excerpt": "dedicated boot pair missing",
                "proof": proof,
            })
        };
        let base = json!({
            "generic_only": rej("g"),
            "half_pair": rej("h"),
            "symlink": rej("s"),
            "writable_ancestor": rej("w"),
            "legacy_signing_config": {
                "ready": false,
                "exit_code": 2,
                "migration_error": true,
                "echoed_secret_value": false,
                "error_excerpt": "public_key_file is removed in RFC-0009",
                "proof": "l"
            },
            "explicit_pair": {
                "fallback_kernel": "/boot/vmlinuz-custom",
                "fallback_initrd": "/boot/initrd-custom",
                "selection": {
                    "run": "100.1.200",
                    "source": "fixed",
                    "rpm": null,
                    "boot": {
                        "kernel_sha256": explicit_boot.kernel_sha256,
                        "initrd_sha256": explicit_boot.initrd_sha256,
                        "combined_initrd_sha256": explicit_boot.combined_initrd_sha256,
                        "overlay_sha256": explicit_boot.overlay_sha256,
                        "profile_sha256": explicit_boot.profile_sha256,
                        "composition_sha256": explicit_boot.composition_sha256,
                    },
                    "transport": "af-vsock-3lane-v1",
                    "argv": native_argv("100.1.200"),
                    "descriptor_hashes": {
                        "kernel_sha256": explicit_boot.kernel_sha256,
                        "initrd_sha256": explicit_boot.combined_initrd_sha256,
                    },
                    "proof": "e-sel"
                },
                "proof": "e"
            }
        });

        let parsed: super::Discovery = serde_json::from_value(base.clone())?;
        let mut verifier = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        super::validate_discovery(&mut verifier, &parsed, &explicit_boot)?;

        let mut bad_generic = base.clone();
        bad_generic["generic_only"]["ready"] = json!(true);
        let parsed: super::Discovery = serde_json::from_value(bad_generic)?;
        let mut v = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        assert!(super::validate_discovery(&mut v, &parsed, &explicit_boot).is_err());

        let mut echoed = base;
        echoed["legacy_signing_config"]["echoed_secret_value"] = json!(true);
        let parsed: super::Discovery = serde_json::from_value(echoed)?;
        let mut v = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        assert!(super::validate_discovery(&mut v, &parsed, &explicit_boot).is_err());
        Ok(())
    }

    #[test]
    fn reconnect_validation_requires_revision_three_and_new_lease() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        for p in ["rec", "pg", "cleanup", "argv", "guest"] {
            fs::write(root.join(p), "capture")?;
        }
        let b_boot = boot('7', '8');
        let project_b = super::ProjectLock {
            rpm: super::Rpm {
                nevra: "kernel-obs-build-0:1-1.aarch64".into(),
                repository: "obsr-qa-kvm-test/standard".into(),
                sha256: "9".repeat(64),
            },
            boot: boot('7', '8'),
            guest_release: "6.4.0-qa-b".into(),
        };
        let base = json!({
            "worker": "worker-a",
            "previous_lease_id": 41,
            "reconnected_lease_id": 42,
            "negotiated_revision": 3,
            "previous_lease_reused": false,
            "project_first_restored_after_negotiation": true,
            "post_reconnect_job": {
                "attempt": {
                    "id": {"job_id": 50, "attempt": 1, "lease_id": 42},
                    "worker": "worker-a", "slot": 0, "policy": "project-first",
                    "resolved": {
                        "nevra": "kernel-obs-build-0:1-1.aarch64",
                        "repository": "obsr-qa-kvm-test/standard",
                        "sha256": "9".repeat(64)
                    },
                    "selections": [{
                        "run": "50.1.42",
                        "source": "project",
                        "rpm": {
                            "nevra": "kernel-obs-build-0:1-1.aarch64",
                            "repository": "obsr-qa-kvm-test/standard",
                            "sha256": "9".repeat(64)
                        },
                        "boot": {
                            "kernel_sha256": b_boot.kernel_sha256,
                            "initrd_sha256": b_boot.initrd_sha256,
                            "combined_initrd_sha256": b_boot.combined_initrd_sha256,
                            "overlay_sha256": b_boot.overlay_sha256,
                            "profile_sha256": b_boot.profile_sha256,
                            "composition_sha256": b_boot.composition_sha256,
                        },
                        "transport": "af-vsock-3lane-v1",
                        "argv": native_argv("50.1.42"),
                        "descriptor_hashes": {
                            "kernel_sha256": b_boot.kernel_sha256,
                            "initrd_sha256": b_boot.combined_initrd_sha256,
                        },
                        "proof": "argv"
                    }],
                    "authenticated_lanes": ["control", "log", "artifact"],
                    "ready": true, "started": true, "log_bytes": 128,
                    "packages": [{"name": "qa-kvm-b-1-1.noarch.rpm", "sha256": "a".repeat(64)}],
                    "ledger": {
                        "assignments": [{"job_id": 50, "attempt": 1, "lease_id": 42}],
                        "finishes": [{"id": {"job_id": 50, "attempt": 1, "lease_id": 42}, "outcome": "succeeded", "boot_failure": null, "sequence": 10}],
                        "requeues": 0, "badhost_records": 0, "sizing_retries": 0, "training_samples": 0, "proof": "pg"
                    },
                    "cleanup": {
                        "qemu_processes": 0, "helper_processes": 0, "open_boot_fds": 0,
                        "transient_paths": 0, "slot_released": true, "proof": "cleanup"
                    }
                },
                "guest": {
                    "run": "50.1.42", "release": "6.4.0-qa-b", "sequence": 5, "root_assembled": true,
                    "telemetry_samples": 1, "proof": "guest",
                    "drivers": {"virtio_pci": "builtin", "virtio_blk": "builtin", "vsock": "builtin", "ext4": "builtin"}
                }
            },
            "proof": "rec"
        });

        let parsed: super::Reconnect = serde_json::from_value(base.clone())?;
        let mut verifier = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        super::validate_reconnect(&mut verifier, &parsed, "worker-a", &project_b)?;

        let mut bad_rev = base.clone();
        bad_rev["negotiated_revision"] = json!(2);
        let parsed: super::Reconnect = serde_json::from_value(bad_rev)?;
        let mut v = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        assert!(super::validate_reconnect(&mut v, &parsed, "worker-a", &project_b).is_err());

        let mut reused = base;
        reused["previous_lease_reused"] = json!(true);
        let parsed: super::Reconnect = serde_json::from_value(reused)?;
        let mut v = Validator {
            root: &root,
            arch: Arch::Aarch64,
            proofs: HashSet::new(),
            jobs: HashSet::new(),
            runs: HashSet::new(),
        };
        assert!(super::validate_reconnect(&mut v, &parsed, "worker-a", &project_b).is_err());
        Ok(())
    }
}
