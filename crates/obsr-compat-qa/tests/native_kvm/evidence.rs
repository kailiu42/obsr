//! Offline checker for one authorized project-only native pool run.
//! `expected.json` locks the inputs; `observed.json` relates host captures to
//! assignments, launch and settlement. This checks evidence, not attestation.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env,
    ffi::OsStr,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::hex_digest;
use super::install::{
    Discovery, Install, Reconnect, ReleaseLock, validate_discovery, validate_install,
    validate_reconnect,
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
    fn key(&self) -> (&str, &str, &str) {
        (&self.sha256, &self.repository, &self.nevra)
    }

    fn validate(&self) -> Result<()> {
        self.validate_package("kernel-obs-build")
    }

    fn validate_package(&self, package: &str) -> Result<()> {
        ensure!(
            self.nevra
                .strip_prefix(package)
                .is_some_and(|s| s.starts_with('-'))
                && !self.nevra.chars().any(char::is_whitespace)
                && self
                    .repository
                    .split_once('/')
                    .is_some_and(|(project, repo)| {
                        !project.is_empty() && !repo.is_empty() && !repo.contains('/')
                    }),
            "expected {package} NEVRA and project/repository origin"
        );
        sha256(&self.sha256)
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Boot {
    pub(super) kernel_sha256: String,
    pub(super) initrd_sha256: String,
    // SHA-256 of raw initrd, zero-padded to 4 bytes, followed by the overlay.
    pub(super) combined_initrd_sha256: String,
    pub(super) overlay_sha256: String,
    pub(super) profile_sha256: String,
    pub(super) composition_sha256: String,
    agent_sha256: String,
    agent_rpm_sha256: Option<String>,
    tool_closure_sha256: String,
    protocol_minor: u32,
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
            &self.agent_sha256,
            &self.tool_closure_sha256,
        ] {
            sha256(digest)?;
        }
        if let Some(rpm) = &self.agent_rpm_sha256 {
            sha256(rpm)?;
        }
        ensure!(
            self.protocol_minor == 0,
            "unexpected guest builder protocol minor"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectLock {
    pub(super) rpm: Rpm,
    pub(super) boot: Boot,
    pub(super) guest_release: String,
    agent_package: Option<Rpm>,
    #[serde(default)]
    tool_suppliers: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureLock {
    rpm: Option<Rpm>,
    boot: Option<Boot>,
    agent_package: Option<Rpm>,
    tool_suppliers: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    version: u32,
    arch: Arch,
    release: ReleaseLock,
    project_a: ProjectLock,
    project_b: ProjectLock,
    leap: ProjectLock,
    bootstrap: ProjectLock,
    partial_tools: ProjectLock,
    all_tools: ProjectLock,
    failures: BTreeMap<FailureKind, FailureLock>,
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
#[serde(rename_all = "snake_case")]
enum Source {
    Project,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    run: String,
    source: Source,
    // RPM from the selected-boot trace, not copied from the resolved inputs.
    rpm: Rpm,
    boot: Boot,
    transport: String,
    pub(super) argv: Vec<String>,
    // Hashes from the FDs referenced by argv, independent of the boot trace.
    descriptor_hashes: Option<Descriptors>,
    overlay: PathBuf,
    extraction: Extraction,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptors {
    kernel_sha256: String,
    initrd_sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Ord, PartialOrd, PartialEq, Eq)]
enum ToolName {
    #[serde(rename = "modprobe")]
    Modprobe,
    #[serde(rename = "mkfs.ext4")]
    Mkfs,
}

impl ToolName {
    fn paths(self, supplemental: bool) -> &'static [&'static str] {
        match (self, supplemental) {
            (Self::Modprobe, true) => {
                &["/usr/sbin/modprobe", "/sbin/modprobe", "/usr/bin/modprobe"]
            }
            (Self::Modprobe, false) => &[
                "/usr/sbin/modprobe",
                "/sbin/modprobe",
                "/usr/bin/modprobe",
                "/bin/modprobe",
            ],
            (Self::Mkfs, true) => &["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"],
            (Self::Mkfs, false) => &[
                "/usr/sbin/mkfs.ext4",
                "/sbin/mkfs.ext4",
                "/usr/bin/mkfs.ext4",
                "/bin/mkfs.ext4",
            ],
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInputs {
    rpm: Rpm,
    arch: Arch,
    source_url: Option<String>,
    rpm_file: PathBuf,
    kernel_file: PathBuf,
    initrd_file: PathBuf,
    inventory_proof: PathBuf,
    modprobe_required: bool,
    tools: BTreeMap<ToolName, Tool>,
}

enum InitrdCase {
    Leap,
    PartialTools,
    AllTools,
}

impl InitrdCase {
    fn check_inventory(self, raw: &RawInputs, declares_agent: bool) -> Result<()> {
        // Tool closures are validated when the raw inputs are registered.
        match self {
            Self::Leap => {
                ensure!(
                    !declares_agent,
                    "stock Leap must not declare an agent package"
                );
                ensure!(
                    raw.source_url.as_deref().is_some_and(|url| {
                        url.starts_with("https://") && !url.chars().any(char::is_whitespace)
                    }),
                    "stock Leap must independently record upstream HTTPS provenance"
                );
            }
            Self::PartialTools => ensure!(
                raw.modprobe_required && raw.tools.len() == 1,
                "partial_tools must require both tools and directly provide exactly one usable tool"
            ),
            Self::AllTools => ensure!(
                raw.modprobe_required && raw.tools.len() == 2,
                "all_tools must directly provide both required tools and their closure"
            ),
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    path: String,
    // Independently resolved link paths, including any merged-/usr aliases.
    links: BTreeMap<String, String>,
    // Canonical regular-file paths, from the initrd or from frozen supply RPMs.
    files: BTreeMap<String, ElfFile>,
    // DT_NEEDED soname to its located path, before symlink resolution.
    libraries: BTreeMap<String, String>,
    config: Option<ConfigFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ElfFile {
    isa: Arch,
    mode: u32,
    sha256: String,
    interpreter: Option<String>,
    needed: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    path: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extraction {
    tools: BTreeMap<ToolName, Tool>,
    // Private overlay destination to frozen provider RPM and member digest.
    members: BTreeMap<String, ExtractedMember>,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtractedMember {
    rpm_sha256: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentCapture {
    rpm: Rpm,
    rpm_file: PathBuf,
    elf_file: PathBuf,
    protocol_file: PathBuf,
    proof: PathBuf,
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

#[derive(Debug, Deserialize, PartialEq, Eq)]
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
    active_cids: u64,
    attached_disks: u64,
    slot_released: bool,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerAttempt {
    pub(super) id: AttemptId,
    pub(super) worker: String,
    pub(super) slot: u32,
    // The boot-eligible resolved candidate, not the repository's latest RPM.
    resolved: Option<Rpm>,
    declared_agent: Option<Rpm>,
    qemu_launches: u64,
    launch_proof: PathBuf,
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
    diagnostic: String,
    rpm_file: Option<PathBuf>,
    agent_rpm_file: Option<PathBuf>,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    leap: LocalBuild,
    bootstrap: LocalBuild,
    offline_enter: Selection,
    offline_network_isolated: bool,
    offline_reused_root: bool,
    offline_exit_code: i32,
    offline_qemu_launches: u64,
    offline_proof: PathBuf,
    missing_cache: LocalRejection,
    corrupt_cache: LocalRejection,
    changed_composition: LocalRejection,
    old_root: LocalRejection,
    wrong_isa: LocalRejection,
    default_container: DefaultContainer,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalBuild {
    online_install: Selection,
    online_build: Selection,
    guest: Guest,
    authenticated_lanes: Vec<Lane>,
    log_bytes: u64,
    packages: Vec<Artifact>,
    packages_dir: PathBuf,
    qemu_launches: u64,
    trust_prompt_proof: PathBuf,
    online_proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRejection {
    exit_code: i32,
    qemu_launches: u64,
    root_reused: bool,
    diagnostic: String,
    proof: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultContainer {
    tool: String,
    explicit_backend: bool,
    qemu_launches: u64,
    packages: Vec<Artifact>,
    packages_dir: PathBuf,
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
struct HostFaultReceipt {
    #[serde(rename = "target")]
    _target: String,
    result: Settlement,
    requeues: u64,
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
    qemu_launches: u64,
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
struct FailureCase {
    failure: Failure,
    recovery: Success,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnresolvedAgent {
    state: String,
    diagnostic: String,
    qemu_launches: u64,
    ledger: Ledger,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CaptureKind {
    Native,
    Replay,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    version: u32,
    arch: Arch,
    capture_kind: CaptureKind,
    worker_slots: u32,
    pool_proof: PathBuf,
    install: Install,
    discovery: Discovery,
    project_a: Success,
    project_rpm_replaced: Replacement,
    project_b: Success,
    project_a_running: Running,
    leap: Success,
    bootstrap: Success,
    partial_tools: Success,
    all_tools: Success,
    inputs: Vec<RawInputs>,
    agents: Vec<AgentCapture>,
    supplier_rpms: BTreeMap<String, PathBuf>,
    local: Local,
    failures: BTreeMap<FailureKind, FailureCase>,
    unresolved_agent: UnresolvedAgent,
    reconnect: Reconnect,
    host_fault: HostFault,
    recipe_failure: Recipe,
    oom: Oom,
    cancel: Cancel,
    budgets: Budgets,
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

fn selected<'a>(selections: &'a [Selection], rpm: &Rpm, boot: &Boot) -> Result<&'a Selection> {
    let [selection] = selections else {
        anyhow::bail!(
            "expected exactly one selected boot, got {}",
            selections.len()
        );
    };
    ensure!(
        selection.source == Source::Project && &selection.rpm == rpm,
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

fn candidate(attempt: &ServerAttempt, rpm: Option<&Rpm>, agent: Option<&Rpm>) -> Result<()> {
    ensure!(
        attempt.resolved.as_ref() == rpm && attempt.declared_agent.as_ref() == agent,
        "resolved project boot inputs do not match lock: {:?} {:?}",
        attempt.resolved,
        attempt.declared_agent
    );
    Ok(())
}

struct CheckedInputs<'a> {
    raw: &'a RawInputs,
    kernel_sha256: String,
    initrd_sha256: String,
    padded_initrd: Sha256,
}

fn composition(arch: Arch, selection: &Selection) -> Result<String> {
    let boot = &selection.boot;
    let mut hash = Sha256::new();
    hash.update(b"obsr-kvm-boot-composition-v4\0");
    for field in [
        arch.as_str(),
        arch.qemu().1,
        &selection.transport,
        &selection.rpm.repository,
    ] {
        digest_field(&mut hash, field.as_bytes());
    }
    let mut decoded = [0; 32];
    let mut hex = |value: &str| -> Result<[u8; 32]> {
        sha256(value)?;
        for (to, from) in decoded.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
            *to = u8::from_str_radix(std::str::from_utf8(from)?, 16)?;
        }
        Ok(decoded)
    };
    for field in [
        &selection.rpm.sha256,
        &boot.kernel_sha256,
        &boot.initrd_sha256,
        &boot.overlay_sha256,
        &boot.profile_sha256,
        &boot.agent_sha256,
        &boot.tool_closure_sha256,
    ] {
        hash.update(hex(field)?);
    }
    if let Some(rpm) = &boot.agent_rpm_sha256 {
        hash.update([1]);
        hash.update(hex(rpm)?);
    } else {
        hash.update([0]);
    }
    hash.update(boot.protocol_minor.to_le_bytes());
    Ok(hex_digest(&hash.finalize()))
}

fn archive_path(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|path| {
        path.split('/')
            .all(|name| !matches!(name, "" | "." | "..") && !name.chars().any(char::is_control))
    })
}

struct ToolClosure<'a> {
    program: &'a ElfFile,
    loader: Option<(&'a str, &'a ElfFile)>,
    libraries: BTreeMap<&'a str, &'a ElfFile>,
}

impl Tool {
    fn closure(&self, name: ToolName, arch: Arch, supplemental: bool) -> Result<ToolClosure<'_>> {
        ensure!(
            name.paths(supplemental).contains(&self.path.as_str()),
            "wrong lookup path for {name:?}"
        );
        let mut used_links = HashSet::new();
        let mut used_files = HashSet::new();
        let mut file_at = |path: &str| -> Result<&ElfFile> {
            let mut path = path;
            let mut links = HashSet::new();
            while let Some((link, target)) = self.links.get_key_value(path) {
                ensure!(
                    archive_path(link) && links.insert(link.as_str()),
                    "invalid or cyclic link: {link}"
                );
                used_links.insert(link.as_str());
                path = target;
            }
            ensure!(archive_path(path), "invalid initrd/RPM file path: {path}");
            let (path, file) = self
                .files
                .get_key_value(path)
                .with_context(|| format!("missing ELF closure member: {path}"))?;
            ensure!(
                file.isa == arch && file.mode & 0o170000 == 0o100000,
                "wrong ISA or mode: {path}"
            );
            sha256(&file.sha256)?;
            used_files.insert(path.as_str());
            Ok(file)
        };
        let program = file_at(&self.path)?;
        ensure!(program.mode & 0o111 != 0, "{name:?} is not executable");
        let mut needed: Vec<&str> = program.needed.iter().map(String::as_str).collect();
        let loader = if let Some(path) = program.interpreter.as_deref() {
            let leaf = match arch {
                Arch::X86_64 => "ld-linux-x86-64.so.2",
                Arch::Aarch64 => "ld-linux-aarch64.so.1",
            };
            ensure!(
                !supplemental || path.rsplit('/').next() == Some(leaf),
                "wrong ELF interpreter: {path}"
            );
            let loader = file_at(path)?;
            ensure!(
                loader.mode & 0o111 != 0 && loader.interpreter.is_none(),
                "loader must be directly executable: {path}"
            );
            needed.extend(loader.needed.iter().map(String::as_str));
            Some((path, loader))
        } else {
            ensure!(needed.is_empty(), "dynamic tool has no ELF interpreter");
            None
        };
        let mut libraries = BTreeMap::new();
        while let Some(soname) = needed.pop() {
            let absolute = !supplemental && archive_path(soname);
            ensure!(
                !soname.is_empty() && !soname.contains('$') && (absolute || !soname.contains('/')),
                "invalid library name"
            );
            if libraries.contains_key(soname) {
                continue;
            }
            let path = self
                .libraries
                .get(soname)
                .with_context(|| format!("missing ELF dependency {soname}"))?;
            ensure!(
                if absolute {
                    path == soname
                } else {
                    path.rsplit('/').next() == Some(soname)
                },
                "library path does not match {soname}"
            );
            let file = file_at(path)?;
            // glibc can also be executed directly: PT_INTERP is ignored when mapped as a library.
            needed.extend(file.needed.iter().map(String::as_str));
            libraries.insert(soname, file);
        }
        ensure!(
            used_links.len() == self.links.len()
                && used_files.len() == self.files.len()
                && libraries.len() == self.libraries.len(),
            "unneeded object in {name:?} ELF closure"
        );
        Ok(ToolClosure {
            program,
            loader,
            libraries,
        })
    }
}

fn hash_input(path: &Path, mut hash: Sha256, limit: u64) -> Result<(Sha256, u64)> {
    let mut input = fs::File::open(path)?.take(limit + 1);
    let mut count = 0;
    let mut buffer = [0; 32 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
        count += read as u64;
    }
    ensure!(count <= limit, "oversized raw artifact {}", path.display());
    Ok((hash, count))
}

fn digest_file(path: &Path, limit: u64) -> Result<String> {
    let (hash, _) = hash_input(path, Sha256::new(), limit)?;
    Ok(hex_digest(&hash.finalize()))
}

fn inspect_kernel(path: &Path, arch: Arch) -> Result<()> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 0x238];
    match arch {
        Arch::X86_64 => {
            file.read_exact(&mut header)?;
            ensure!(
                &header[0x202..0x206] == b"HdrS" && header[0x236] & 1 != 0,
                "captured project kernel is not an x86_64 bzImage"
            );
        }
        Arch::Aarch64 => {
            file.read_exact(&mut header[..64])?;
            ensure!(
                &header[0x38..0x3c] == b"ARM\x64" && header[0x18] & 1 == 0,
                "captured project kernel is not a little-endian arm64 Image"
            );
        }
    }
    Ok(())
}

struct CpioEntry<'a> {
    mode: u32,
    bytes: &'a [u8],
}

fn overlay_entries(mut input: &[u8]) -> Result<BTreeMap<String, CpioEntry<'_>>> {
    let mut entries = BTreeMap::new();
    loop {
        let header = input.get(..110).context("truncated overlay header")?;
        ensure!(header.starts_with(b"070701"), "expected a raw newc overlay");
        let field = |start| -> Result<u32> {
            Ok(u32::from_str_radix(
                std::str::from_utf8(&header[start..start + 8])?,
                16,
            )?)
        };
        let mode = field(14)?;
        let size = field(54)? as usize;
        let namesize = field(94)? as usize;
        ensure!(
            (2..=4096).contains(&namesize) && size <= input.len(),
            "invalid overlay lengths"
        );
        let end_name = 110 + namesize;
        let start_data = end_name.next_multiple_of(4);
        let end_data = start_data + size;
        let next = end_data.next_multiple_of(4);
        let name = input.get(110..end_name).context("truncated overlay path")?;
        let name = std::str::from_utf8(
            name.strip_suffix(b"\0")
                .context("unterminated overlay path")?,
        )?;
        let bytes = input
            .get(start_data..end_data)
            .context("truncated overlay member")?;
        input = input.get(next..).context("truncated overlay alignment")?;
        if name == "TRAILER!!!" {
            ensure!(
                bytes.is_empty() && input.is_empty(),
                "unexpected bytes beyond overlay trailer"
            );
            return Ok(entries);
        }
        let path = format!("/{name}");
        ensure!(
            archive_path(&path) && (path == "/obsr" || path.starts_with("/obsr/")),
            "overlay overwrites project path {path}"
        );
        if mode & 0o170000 == 0o040000 {
            ensure!(bytes.is_empty(), "nonempty overlay directory entry {path}");
        }
        ensure!(
            entries.insert(path, CpioEntry { mode, bytes }).is_none(),
            "duplicate overlay path {name}"
        );
    }
}

fn overlay_file<'a>(
    entries: &BTreeMap<String, CpioEntry<'a>>,
    path: &str,
) -> Result<(bool, &'a [u8])> {
    let mut path = path;
    let mut followed = HashSet::new();
    loop {
        let entry = entries
            .get(path)
            .with_context(|| format!("missing overlay member {path}"))?;
        match entry.mode {
            0o100644 | 0o100755 => return Ok((entry.mode == 0o100755, entry.bytes)),
            0o120777 if path.starts_with("/obsr/tools/") => {
                ensure!(followed.insert(path), "overlay link cycle: {path}");
                path = std::str::from_utf8(entry.bytes)?;
                ensure!(
                    archive_path(path) && path.starts_with("/obsr/tools/"),
                    "overlay link leaves private tools"
                );
            }
            _ => bail!("invalid mode or alias for overlay member {path}"),
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct EarlyTools {
    modprobe: Option<String>,
    mkfs_ext4: Option<String>,
    modprobe_loader: Option<String>,
    mkfs_ext4_loader: Option<String>,
    mkfs_ext4_config: Option<String>,
    tool_library_path: Option<String>,
}

const TOOL_ROOT: &str = "/obsr/tools/root";
const TOOL_LIB: &str = "/obsr/tools/lib";
const MKFS_CONFIG: &str = "/obsr/tools/root/etc/mke2fs.conf";
const RPM_LIMIT: u64 = 1024 * 1024 * 1024;
const BOOT_MEMBER_LIMIT: u64 = 512 * 1024 * 1024;
const OVERLAY_LIMIT: u64 = 32 * 1024 * 1024;

fn bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "oversized capture {}",
        path.display()
    );
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolRange {
    min: u32,
    max: u32,
}

fn inspect_agent(bytes: &[u8], arch: Arch) -> Result<()> {
    let header = bytes.get(..64).context("truncated agent ELF header")?;
    let machine = match arch {
        Arch::X86_64 => 62u16,
        Arch::Aarch64 => 183u16,
    };
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && header[18..20] == machine.to_le_bytes()
            && matches!(u16::from_le_bytes(header[16..18].try_into()?), 2 | 3),
        "guest agent is not a native ELF executable"
    );
    let offset = usize::try_from(u64::from_le_bytes(header[32..40].try_into()?))?;
    let size = usize::from(u16::from_le_bytes(header[54..56].try_into()?));
    let count = usize::from(u16::from_le_bytes(header[56..58].try_into()?));
    ensure!(
        size == 56 && count > 0,
        "agent ELF has no valid program table"
    );
    let end = offset
        .checked_add(size * count)
        .context("agent ELF table overflow")?;
    let mut loadable = false;
    for program in bytes
        .get(offset..end)
        .context("truncated agent ELF program table")?
        .chunks_exact(size)
    {
        let kind = u32::from_le_bytes(program[..4].try_into()?);
        ensure!(kind != 3, "guest agent requires an ELF interpreter");
        loadable |= kind == 1;
    }
    ensure!(loadable, "guest agent has no ELF load segment");
    Ok(())
}

fn digest_field(hash: &mut Sha256, data: &[u8]) {
    hash.update((data.len() as u64).to_le_bytes());
    hash.update(data);
}

fn check_material(
    raw: &RawInputs,
    extraction: &Extraction,
    suppliers: Option<&BTreeSet<String>>,
    entries: &BTreeMap<String, CpioEntry<'_>>,
    early_bytes: &[u8],
) -> Result<String> {
    let mut early = EarlyTools::default();
    let mut required = BTreeMap::new();
    let mut expect_file = |path: String, hash: &str, executable: bool| -> Result<()> {
        sha256(hash)?;
        let (actual_exec, bytes) = overlay_file(entries, &path)?;
        ensure!(
            actual_exec == executable && hex_digest(&Sha256::digest(bytes)) == hash,
            "wrong content or mode for supplied overlay member {path}"
        );
        let member = extraction
            .members
            .get(&path)
            .with_context(|| format!("missing extraction receipt for {path}"))?;
        sha256(&member.rpm_sha256)?;
        ensure!(
            member.sha256 == hash
                && suppliers.is_none_or(|suppliers| suppliers.contains(&member.rpm_sha256)),
            "{path} was not extracted from a locked supplying RPM"
        );
        required.insert(path, (executable, bytes));
        Ok(())
    };
    let required_tools = [ToolName::Modprobe, ToolName::Mkfs]
        .into_iter()
        .filter(|&name| name == ToolName::Mkfs || raw.modprobe_required);
    let missing: BTreeSet<_> = required_tools
        .filter(|name| !raw.tools.contains_key(name))
        .collect();
    ensure!(
        extraction.tools.keys().eq(&missing),
        "extract only unavailable initrd tools (expected {missing:?})"
    );
    for (name, program, interpreter) in [
        (
            ToolName::Modprobe,
            &mut early.modprobe,
            &mut early.modprobe_loader,
        ),
        (
            ToolName::Mkfs,
            &mut early.mkfs_ext4,
            &mut early.mkfs_ext4_loader,
        ),
    ] {
        if name == ToolName::Modprobe && !raw.modprobe_required {
            continue;
        }
        if let Some(tool) = raw.tools.get(&name) {
            *program = Some(tool.path.clone());
            continue;
        }
        let tool = &extraction.tools[&name];
        let closure = tool.closure(name, raw.arch, true)?;
        let dest = format!("{TOOL_ROOT}{}", tool.path);
        expect_file(dest.clone(), &closure.program.sha256, true)?;
        *program = Some(dest);
        if let Some((path, loader)) = closure.loader {
            let dest = format!("{TOOL_ROOT}{path}");
            expect_file(dest.clone(), &loader.sha256, true)?;
            *interpreter = Some(dest);
            early.tool_library_path = Some(TOOL_LIB.into());
        }
        for (soname, file) in closure.libraries {
            expect_file(
                format!("{TOOL_LIB}/{soname}"),
                &file.sha256,
                file.mode & 0o111 != 0,
            )?;
        }
        match name {
            ToolName::Modprobe => {
                ensure!(tool.config.is_none(), "unexpected modprobe configuration")
            }
            ToolName::Mkfs => {
                let config = tool
                    .config
                    .as_ref()
                    .context("extracted mkfs.ext4 lacks mke2fs.conf")?;
                ensure!(
                    ["/etc/mke2fs.conf", "/usr/etc/mke2fs.conf"].contains(&config.path.as_str()),
                    "wrong mkfs.ext4 configuration source"
                );
                expect_file(MKFS_CONFIG.into(), &config.sha256, false)?;
                early.mkfs_ext4_config = Some(MKFS_CONFIG.into());
            }
        }
    }
    ensure!(
        required.len() == extraction.members.len(),
        "extraneous extracted members"
    );
    let observed: EarlyTools =
        serde_json::from_slice(early_bytes).context("parse appended /obsr/early-tools")?;
    ensure!(
        early == observed,
        "overlay early-tool paths differ from independently resolved tools"
    );
    let mut allowed = BTreeSet::new();
    for path in required.keys().map(String::as_str).chain([
        "/obsr/runner",
        "/obsr/profile",
        "/obsr/early-tools",
    ]) {
        let mut path = path;
        allowed.insert(path);
        while let Some((parent, _)) = path.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            allowed.insert(parent);
            ensure!(
                entries.get(parent).is_some_and(|dir| dir.mode == 0o040755),
                "missing or invalid overlay directory {parent}"
            );
            path = parent;
        }
    }
    ensure!(
        entries.keys().map(String::as_str).eq(allowed),
        "overlay adds files outside the missing tool closure and agent metadata"
    );
    let mut digest = Sha256::new();
    digest.update(b"obsr-early-tools-v1\0");
    digest_field(&mut digest, early_bytes);
    for (path, (executable, bytes)) in required {
        digest_field(&mut digest, path.trim_start_matches('/').as_bytes());
        digest.update([u8::from(executable)]);
        digest_field(&mut digest, bytes);
    }
    Ok(hex_digest(&digest.finalize()))
}

pub(super) struct Validator<'a> {
    root: &'a Path,
    arch: Arch,
    proofs: HashSet<PathBuf>,
    jobs: HashSet<u64>,
    runs: HashSet<String>,
    worker_slots: u32,
    inputs: BTreeMap<(&'a str, &'a str, &'a str), CheckedInputs<'a>>,
    agents: BTreeMap<&'a str, &'a AgentCapture>,
    suppliers: BTreeSet<&'a str>,
    worker_agent: &'a str,
    osc_agent: &'a str,
}

impl<'a> Validator<'a> {
    fn capture(&self, path: &Path) -> Result<PathBuf> {
        ensure!(
            path.components().next().is_some()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
            "proof must be a relative capture path: {}",
            path.display()
        );
        let resolved = self
            .root
            .join(path)
            .canonicalize()
            .with_context(|| format!("missing raw proof {}", path.display()))?;
        ensure!(
            resolved.starts_with(self.root)
                && !["expected.json", "observed.json", "release.json"]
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
        Ok(resolved)
    }

    pub(super) fn proof(&mut self, path: &Path) -> Result<()> {
        let resolved = self.capture(path)?;
        ensure!(
            self.proofs.insert(resolved),
            "raw proof reused: {}",
            path.display()
        );
        Ok(())
    }

    fn register_inputs(&mut self, observed: &'a Observed) -> Result<()> {
        for (digest, path) in &observed.supplier_rpms {
            sha256(digest)?;
            ensure!(
                digest_file(&self.capture(path)?, RPM_LIMIT)? == *digest,
                "supplier RPM capture does not match {digest}"
            );
            self.suppliers.insert(digest);
        }
        for raw in &observed.inputs {
            raw.rpm.validate()?;
            ensure!(
                raw.arch == self.arch
                    && raw.rpm.nevra.ends_with(&format!(".{}", self.arch.as_str())),
                "wrong raw initrd/RPM ISA for {}",
                raw.rpm.nevra
            );
            self.proof(&raw.inventory_proof)?;
            ensure!(
                digest_file(&self.capture(&raw.rpm_file)?, RPM_LIMIT)? == raw.rpm.sha256,
                "captured project RPM differs from its pinned SHA-256"
            );
            let kernel = self.capture(&raw.kernel_file)?;
            inspect_kernel(&kernel, self.arch)?;
            let kernel_sha256 = digest_file(&kernel, BOOT_MEMBER_LIMIT)?;
            let (mut padded_initrd, size) = hash_input(
                &self.capture(&raw.initrd_file)?,
                Sha256::new(),
                BOOT_MEMBER_LIMIT,
            )?;
            let initrd_sha256 = hex_digest(&padded_initrd.clone().finalize());
            padded_initrd.update(&[0; 3][..((4 - size % 4) % 4) as usize]);
            for (&name, tool) in &raw.tools {
                tool.closure(name, raw.arch, false)?;
                ensure!(
                    tool.config.is_none(),
                    "raw tool availability is not an extracted config"
                );
            }
            ensure!(
                self.inputs
                    .insert(
                        raw.rpm.key(),
                        CheckedInputs {
                            raw,
                            kernel_sha256,
                            initrd_sha256,
                            padded_initrd
                        }
                    )
                    .is_none(),
                "duplicate raw inputs for {}",
                raw.rpm.sha256
            );
        }
        for agent in &observed.agents {
            self.proof(&agent.proof)?;
            agent.rpm.validate_package("obsr-guest-agent")?;
            ensure!(
                agent
                    .rpm
                    .nevra
                    .ends_with(&format!(".{}", self.arch.as_str()))
                    && digest_file(&self.capture(&agent.rpm_file)?, RPM_LIMIT)? == agent.rpm.sha256,
                "captured agent RPM differs from its pin or native ISA"
            );
            ensure!(
                self.agents.insert(&agent.rpm.sha256, agent).is_none(),
                "duplicate agent RPM capture"
            );
        }
        Ok(())
    }

    fn material(
        &self,
        selection: &Selection,
        agent_package: Option<&Rpm>,
        suppliers: &BTreeSet<String>,
        local: bool,
    ) -> Result<()> {
        let boot = &selection.boot;
        let raw = self
            .inputs
            .get(&selection.rpm.key())
            .context("missing independent project RPM/initrd capture")?;
        ensure!(
            raw.raw.rpm == selection.rpm
                && raw.kernel_sha256 == boot.kernel_sha256
                && raw.initrd_sha256 == boot.initrd_sha256,
            "project selection differs from the independently captured RPM/kernel/initrd"
        );
        let overlay = bounded_bytes(&self.capture(&selection.overlay)?, OVERLAY_LIMIT)?;
        let mut combined = raw.padded_initrd.clone();
        combined.update(&overlay);
        ensure!(
            hex_digest(&combined.finalize()) == boot.combined_initrd_sha256
                && hex_digest(&Sha256::digest(&overlay)) == boot.overlay_sha256,
            "captured overlay does not reproduce the composed initrd bound to QEMU"
        );
        let entries = overlay_entries(&overlay)?;
        let (agent_mode, agent_bytes) = overlay_file(&entries, "/obsr/runner")?;
        let (profile_mode, profile) = overlay_file(&entries, "/obsr/profile")?;
        let (early_mode, early) = overlay_file(&entries, "/obsr/early-tools")?;
        ensure!(
            agent_mode
                && !profile_mode
                && !early_mode
                && hex_digest(&Sha256::digest(agent_bytes)) == boot.agent_sha256
                && hex_digest(&Sha256::digest(profile)) == boot.profile_sha256,
            "overlay agent/profile contents or mode do not match the selected boot"
        );
        if let Some(rpm) = agent_package {
            let agent = self
                .agents
                .get(rpm.sha256.as_str())
                .context("missing independent agent RPM capture")?;
            ensure!(
                &agent.rpm == rpm && boot.agent_rpm_sha256.as_ref() == Some(&rpm.sha256),
                "the declared boot agent package was replaced"
            );
            let elf = bounded_bytes(&self.capture(&agent.elf_file)?, 16 * 1024 * 1024)?;
            inspect_agent(&elf, self.arch)?;
            ensure!(
                elf == agent_bytes,
                "overlay agent differs from declared RPM member"
            );
            let protocol: ProtocolRange = serde_json::from_slice(&bounded_bytes(
                &self.capture(&agent.protocol_file)?,
                4096,
            )?)?;
            ensure!(
                (protocol.min..=protocol.max).contains(&boot.protocol_minor),
                "agent RPM protocol does not match the selected minor"
            );
        } else {
            let digest = if local {
                self.osc_agent
            } else {
                self.worker_agent
            };
            ensure!(
                boot.agent_rpm_sha256.is_none() && boot.agent_sha256 == digest,
                "undeclared agent must come from the verified native release binary"
            );
        }
        for member in selection.extraction.members.values() {
            ensure!(
                self.suppliers.contains(member.rpm_sha256.as_str()),
                "missing independent capture of supplied boot material RPM {}",
                member.rpm_sha256
            );
        }
        ensure!(
            check_material(
                raw.raw,
                &selection.extraction,
                Some(suppliers),
                &entries,
                early
            )? == boot.tool_closure_sha256,
            "overlay does not reproduce the selected tool closure digest"
        );
        ensure!(
            composition(self.arch, selection)? == boot.composition_sha256,
            "boot composition digest differs"
        );
        Ok(())
    }

    fn attempt(&mut self, attempt: &ServerAttempt) -> Result<()> {
        let id = attempt.id;
        ensure!(
            id.job_id > 0
                && id.attempt == 1
                && id.lease_id > 0
                && !attempt.worker.trim().is_empty()
                && attempt.slot < self.worker_slots,
            "missing job, attempt, lease, or worker identity: {id:?}"
        );
        ensure!(
            self.jobs.insert(id.job_id),
            "job reused by another scenario: {}",
            id.job_id
        );
        self.proof(&attempt.ledger.proof)?;
        self.proof(&attempt.launch_proof)?;
        let cleanup = &attempt.cleanup;
        self.proof(&cleanup.proof)?;
        ensure!(
            cleanup.qemu_processes == 0
                && cleanup.helper_processes == 0
                && cleanup.open_boot_fds == 0
                && cleanup.transient_paths == 0
                && cleanup.active_cids == 0
                && cleanup.attached_disks == 0
                && cleanup.slot_released,
            "VM, helper, descriptor, transient files, or slot not reclaimed: {id:?}"
        );
        ensure!(
            attempt.qemu_launches <= 1
                && attempt.qemu_launches
                    == attempt
                        .selections
                        .iter()
                        .filter(|selection| !selection.argv.is_empty())
                        .count() as u64
                && attempt.selections.len() <= 1,
            "{id:?}: boot selection and independent QEMU launch count disagree or show a retry"
        );
        if let Some(selection) = attempt.selections.first() {
            let run = format!("{}.{}.{}", id.job_id, id.attempt, id.lease_id);
            ensure!(
                selection.run == run,
                "selected run {:?} does not match attempt {run}",
                selection.run
            );
        }
        Ok(())
    }

    fn selection(
        &mut self,
        selection: &Selection,
        agent_package: Option<&Rpm>,
        suppliers: &BTreeSet<String>,
        local: bool,
    ) -> Result<()> {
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
        self.proof(&selection.extraction.proof)?;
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
        self.material(selection, agent_package, suppliers, local)?;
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

    pub(super) fn success(&mut self, success: &Success, project: &ProjectLock) -> Result<()> {
        let attempt = &success.attempt;
        self.attempt(attempt)?;
        self.project_control(attempt, project)?;
        let selection = &attempt.selections[0];
        self.guest(&success.guest, selection, &project.guest_release)?;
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
        self.artifact_file(&Path::new("http").join(name), sha256)?;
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
        lock: &FailureLock,
        kind: FailureKind,
        worker: &str,
    ) -> Result<u64> {
        let attempt = &failure.attempt;
        self.attempt(attempt)?;
        self.proof(&failure.proof)?;
        candidate(attempt, lock.rpm.as_ref(), lock.agent_package.as_ref())?;
        ensure!(
            attempt.worker == worker,
            "failure escaped the worker whose slot is being tested"
        );
        let lanes = lanes(&attempt.authenticated_lanes)?.len();
        match kind {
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
            _ => {
                ensure!(
                    attempt.selections.is_empty()
                        && attempt.qemu_launches == 0
                        && lanes == 0
                        && !failure.qemu_exit_before_ready,
                    "project input rejection unexpectedly selected or launched a kernel"
                );
                for (pin, path) in [
                    (lock.rpm.as_ref(), failure.rpm_file.as_deref()),
                    (
                        lock.agent_package.as_ref(),
                        failure.agent_rpm_file.as_deref(),
                    ),
                ] {
                    if let Some(pin) = pin {
                        let path = path.context("missing capture of rejected frozen RPM object")?;
                        ensure!(
                            digest_file(&self.capture(path)?, RPM_LIMIT)? == pin.sha256,
                            "rejected RPM capture does not match its pin"
                        );
                    } else {
                        ensure!(path.is_none(), "absent input unexpectedly has a capture");
                    }
                }
            }
        }
        let stage = if kind.launched() {
            let rpm = lock
                .rpm
                .as_ref()
                .context("missing RPM lock for launched failure")?;
            let boot = lock
                .boot
                .as_ref()
                .context("missing boot digest lock for launched failure")?;
            let selection = selected(&attempt.selections, rpm, boot)?;
            ensure!(
                attempt.qemu_launches == 1,
                "missing failed VM's native QEMU argv"
            );
            self.selection(
                selection,
                lock.agent_package.as_ref(),
                &lock.tool_suppliers,
                false,
            )?;
            Stage::Handshake
        } else {
            Stage::Input
        };
        let diagnostic = failure.diagnostic.as_str();
        ensure!(
            !diagnostic.trim().is_empty()
                && (kind.launched()
                    || kind
                        .diagnostics()
                        .iter()
                        .any(|cause| diagnostic.contains(cause)))
                && fs::read_to_string(self.root.join(&failure.proof))?.contains(diagnostic),
            "missing product diagnostic for {kind:?}"
        );
        let finish = final_settlement(attempt.id, &attempt.ledger, Outcome::Failed, Some(stage))?;
        ensure!(
            !attempt.ready
                && !attempt.started
                && attempt.packages.is_empty()
                && attempt.ledger.training_samples == 0
                && attempt.log_bytes > 0,
            "project boot failure must publish diagnostics only, with no start, RPMs or sizing training"
        );
        Ok(finish.sequence)
    }

    fn local_selection(
        &mut self,
        selection: &Selection,
        project: &ProjectLock,
        mode: &str,
    ) -> Result<()> {
        selected(std::slice::from_ref(selection), &project.rpm, &project.boot)?;
        self.selection(
            selection,
            project.agent_package.as_ref(),
            &project.tool_suppliers,
            true,
        )?;
        let mut modes = unique_value(&selection.argv, "-append")?
            .split_ascii_whitespace()
            .filter_map(|arg| arg.strip_prefix("obsr.local="));
        ensure!(
            modes.next() == Some(mode) && modes.next().is_none(),
            "missing QEMU local {mode} mode"
        );
        Ok(())
    }

    fn artifact_file(&self, path: &Path, expected: &str) -> Result<()> {
        let captured = self.capture(path)?;
        let mut magic = [0; 4];
        fs::File::open(&captured)?.read_exact(&mut magic)?;
        ensure!(
            magic == [0xed, 0xab, 0xee, 0xdb] && digest_file(&captured, RPM_LIMIT)? == expected,
            "captured artifact is not the recorded RPM: {}",
            path.display()
        );
        Ok(())
    }

    fn local_build(&mut self, build: &LocalBuild, project: &ProjectLock) -> Result<()> {
        self.proof(&build.trust_prompt_proof)?;
        self.proof(&build.online_proof)?;
        ensure!(
            fs::read_to_string(self.root.join(&build.trust_prompt_proof))?.contains(
                "KVM boots a guest controlled by the build project; use only projects you trust."
            ),
            "explicit osc KVM must warn about trusting project code"
        );
        self.local_selection(&build.online_install, project, "install")?;
        self.local_selection(&build.online_build, project, "build")?;
        self.guest(&build.guest, &build.online_build, &project.guest_release)?;
        ensure!(
            build.qemu_launches == 2
                && lanes(&build.authenticated_lanes)?.len() == 3
                && build.log_bytes > 0,
            "fresh local build must launch one install and one build VM, with all lanes and logs"
        );
        rpm_products(&build.packages)?;
        for package in &build.packages {
            self.artifact_file(&build.packages_dir.join(&package.name), &package.sha256)?;
        }
        Ok(())
    }

    fn local(&mut self, local: &Local, leap: &ProjectLock, bootstrap: &ProjectLock) -> Result<()> {
        self.local_build(&local.leap, leap)?;
        self.local_build(&local.bootstrap, bootstrap)?;
        self.proof(&local.offline_proof)?;
        self.local_selection(&local.offline_enter, leap, "enter")?;
        ensure!(
            local.offline_network_isolated
                && local.offline_reused_root
                && local.offline_exit_code == 0
                && local.offline_qemu_launches == 1,
            "offline reentry must reuse the same frozen root without network access"
        );
        for (name, rejected, expected) in [
            (
                "missing_cache",
                &local.missing_cache,
                "osc build --backend kvm --clean",
            ),
            (
                "corrupt_cache",
                &local.corrupt_cache,
                "osc build --backend kvm --clean",
            ),
            (
                "changed_composition",
                &local.changed_composition,
                "osc build --backend kvm --clean",
            ),
            (
                "old_root",
                &local.old_root,
                "osc build --backend kvm --clean",
            ),
            (
                "wrong_isa",
                &local.wrong_isa,
                "requires the host architecture",
            ),
        ] {
            self.proof(&rejected.proof)?;
            ensure!(
                rejected.exit_code != 0
                    && rejected.qemu_launches == 0
                    && !rejected.root_reused
                    && rejected.diagnostic.contains(expected)
                    && fs::read_to_string(self.root.join(&rejected.proof))?
                        .contains(&rejected.diagnostic),
                "local {name}: expected rejection before launch with an actionable diagnostic"
            );
        }
        let container = &local.default_container;
        self.proof(&container.proof)?;
        ensure!(
            container.tool == "podman"
                && !container.explicit_backend
                && container.qemu_launches == 0,
            "ordinary osc build should keep the default rootless container backend"
        );
        rpm_products(&container.packages)?;
        for package in &container.packages {
            self.artifact_file(&container.packages_dir.join(&package.name), &package.sha256)?;
        }
        Ok(())
    }

    fn project_control(&mut self, attempt: &ServerAttempt, project: &ProjectLock) -> Result<()> {
        candidate(attempt, Some(&project.rpm), project.agent_package.as_ref())?;
        let selection = selected(&attempt.selections, &project.rpm, &project.boot)?;
        ensure!(
            attempt.qemu_launches == 1
                && !unique_value(&selection.argv, "-append")?
                    .split_ascii_whitespace()
                    .any(|arg| arg.starts_with("obsr.local=")),
            "expected one worker-mode native VM"
        );
        self.selection(
            selection,
            project.agent_package.as_ref(),
            &project.tool_suppliers,
            false,
        )
    }

    fn build_budget(
        &mut self,
        boundary: &BuildBoundary,
        limit: u64,
        project: &ProjectLock,
        before_launch: bool,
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
        self.success(&within.run, project)?;
        self.attempt(rejected)?;
        let stage = if before_launch {
            candidate(rejected, Some(&project.rpm), project.agent_package.as_ref())?;
            ensure!(
                rejected.qemu_launches == 0
                    && rejected.selections.is_empty()
                    && !rejected.started
                    && !rejected.ready
                    && rejected.authenticated_lanes.is_empty()
                    && rejected.ledger.training_samples == 0,
                "over-budget project boot launched"
            );
            Some(Stage::Input)
        } else {
            self.project_control(rejected, project)?;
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
        project: &ProjectLock,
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
        self.success(&within.success, project)?;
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
                && over.qemu_launches == 0
                && ledger_unassigned(ledger),
            "over-budget memory job must stay unassigned and scheduled after a dispatch scan"
        );
        Ok(())
    }

    fn controls(&mut self, expected: &Expected, observed: &Observed) -> Result<()> {
        let host = &observed.host_fault;
        self.attempt(&host.attempt).context("host_fault")?;
        candidate(
            &host.attempt,
            Some(&expected.project_b.rpm),
            expected.project_b.agent_package.as_ref(),
        )?;
        if let Some(selection) = host.attempt.selections.first() {
            let project = &expected.project_b;
            selected(&host.attempt.selections, &project.rpm, &project.boot)?;
            self.selection(
                selection,
                project.agent_package.as_ref(),
                &project.tool_suppliers,
                false,
            )?;
        }
        self.proof(&host.proof)
            .with_context(|| format!("independent host evidence for {:?}", host.fault))?;
        let ledger = &host.attempt.ledger;
        ensure!(
            ledger.assignments.as_slice() == [host.attempt.id]
                && ledger.finishes.is_empty()
                && ledger.requeues == 1
                && ledger.badhost_records == 1
                && ledger.sizing_retries == 0
                && ledger.training_samples == 0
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
        let receipt_path = self.capture(Path::new("http/host_fault-first-attempt.json"))?;
        let receipt: HostFaultReceipt =
            serde_json::from_slice(&bounded_bytes(&receipt_path, 4096)?)
                .context("host_fault: parse independent first-attempt receipt")?;
        ensure!(
            &receipt.result == result && receipt.requeues == ledger.requeues,
            "host_fault: first-attempt receipt differs from the observed result or requeue count"
        );
        let recipe = &observed.recipe_failure;
        self.attempt(&recipe.attempt).context("recipe_failure")?;
        self.project_control(&recipe.attempt, &expected.project_b)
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
                && lanes(&recipe.attempt.authenticated_lanes)?.len() == 3
                && recipe.exit_code != 0
                && recipe.attempt.packages.is_empty()
                && recipe.attempt.log_bytes > 0,
            "recipe_failure: expected a logged, nonzero post-Start recipe exit and no RPMs"
        );

        let oom = &observed.oom;
        self.attempt(&oom.attempt).context("oom")?;
        self.project_control(&oom.attempt, &expected.project_b)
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
        self.attempt(&cancel.attempt).context("cancel")?;
        self.project_control(&cancel.attempt, &expected.project_b)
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

        for (name, limit, budget, before_launch) in [
            (
                "input_bytes",
                expected.budgets.input_bytes,
                &observed.budgets.input_bytes,
                true,
            ),
            (
                "filesystem_bytes",
                expected.budgets.filesystem_bytes,
                &observed.budgets.filesystem_bytes,
                false,
            ),
            (
                "output_bytes",
                expected.budgets.output_bytes,
                &observed.budgets.output_bytes,
                false,
            ),
            (
                "output_files",
                expected.budgets.output_files,
                &observed.budgets.output_files,
                false,
            ),
        ] {
            self.build_budget(budget, limit, &expected.project_b, before_launch)
                .with_context(|| format!("budgets.{name}"))?;
        }
        self.memory_budget(
            &observed.budgets.memory,
            &expected.budgets.memory,
            &expected.project_b,
        )
        .context("budgets.memory")?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum FailureKind {
    KernelMissing,
    BadPackage,
    CorruptInitrd,
    MissingToolSupplier,
    KernelWrongIsa,
    AgentBad,
    AgentWrongIsa,
    AgentProtocol,
    MissingVsock,
    IncompleteHandshake,
    EarlyExit,
}

impl FailureKind {
    const ALL: [Self; 11] = [
        Self::KernelMissing,
        Self::BadPackage,
        Self::CorruptInitrd,
        Self::MissingToolSupplier,
        Self::KernelWrongIsa,
        Self::AgentBad,
        Self::AgentWrongIsa,
        Self::AgentProtocol,
        Self::MissingVsock,
        Self::IncompleteHandshake,
        Self::EarlyExit,
    ];

    fn launched(self) -> bool {
        matches!(
            self,
            Self::MissingVsock | Self::IncompleteHandshake | Self::EarlyExit
        )
    }

    fn agent_negative(self) -> bool {
        matches!(
            self,
            Self::AgentBad | Self::AgentWrongIsa | Self::AgentProtocol
        )
    }

    fn diagnostics(self) -> &'static [&'static str] {
        match self {
            Self::KernelMissing => &["缺少 VMinstall: kernel-obs-build"],
            Self::BadPackage => &["project RPM must contain a nonempty kernel and matching initrd"],
            Self::CorruptInitrd => &[
                "index project initramfs",
                "truncated kernel initrd",
                "unsupported kernel initramfs format",
            ],
            Self::MissingToolSupplier => &[
                "project boot tool not found",
                "project RPMs do not provide ELF interpreter",
                "project RPMs do not provide early tool library",
                "project mkfs.ext4 is missing mke2fs.conf",
            ],
            Self::KernelWrongIsa => &[
                "architecture does not match native ISA",
                "project hostarch does not match native ISA",
                "kernel is not a native bzImage",
                "kernel is not an uncompressed little-endian arm64 Image",
            ],
            Self::AgentBad => &[
                "obsr-guest-agent",
                "validate project guest agent executable",
            ],
            Self::AgentWrongIsa => &["expected native ELF64 program", "does not match native ISA"],
            Self::AgentProtocol => &["guest agent protocol range"],
            Self::MissingVsock | Self::IncompleteHandshake | Self::EarlyExit => &[],
        }
    }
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
    check_case_header(
        expected.version,
        observed.version,
        expected.arch,
        observed.arch,
        observed.capture_kind,
    )?;
    expected.release.validate(expected.arch, release_summary)?;
    ensure!(
        observed.worker_slots >= 2,
        "multi-slot pool was not observed"
    );
    let embedded = |package| {
        let archive = format!(
            "{package}-{}-{}.tar.gz",
            expected.release.version,
            expected.arch.as_str()
        );
        release_summary
            .packages
            .get(&archive)
            .map(|package| package.embedded_agent.sha256.as_str())
            .with_context(|| format!("missing release agent record: {archive}"))
    };
    let a = &expected.project_a;
    let b = &expected.project_b;
    ensure!(
        a.rpm.nevra == b.rpm.nevra
            && a.rpm.repository == b.rpm.repository
            && a.rpm.sha256 != b.rpm.sha256
            && a.boot.kernel_sha256 != b.boot.kernel_sha256
            && a.boot.composition_sha256 != b.boot.composition_sha256
            && a.guest_release != b.guest_release,
        "A/B lock must retain origin and NEVRA but distinguish RPM, kernel, composition and guest release"
    );
    let mut verifier = Validator {
        root,
        arch: observed.arch,
        proofs: HashSet::new(),
        jobs: HashSet::new(),
        runs: HashSet::new(),
        worker_slots: observed.worker_slots,
        inputs: BTreeMap::new(),
        agents: BTreeMap::new(),
        suppliers: BTreeSet::new(),
        worker_agent: embedded("obsr-worker")?,
        osc_agent: embedded("obsr-osc")?,
    };
    verifier.proof(&observed.pool_proof)?;
    validate_install(&mut verifier, &observed.install, &expected.release).context("install")?;
    validate_discovery(&mut verifier, &observed.discovery).context("discovery")?;
    verifier.register_inputs(observed)?;
    ensure!(
        expected.bootstrap.agent_package.is_some(),
        "bootstrap must declare its agent RPM"
    );
    ensure!(
        expected.partial_tools.boot.initrd_sha256 != expected.leap.boot.initrd_sha256
            && expected.partial_tools.boot.initrd_sha256 != expected.all_tools.boot.initrd_sha256,
        "partial_tools must use a distinct controlled initrd"
    );
    for (name, kind, lock) in [
        ("leap", InitrdCase::Leap, &expected.leap),
        (
            "partial_tools",
            InitrdCase::PartialTools,
            &expected.partial_tools,
        ),
        ("all_tools", InitrdCase::AllTools, &expected.all_tools),
    ] {
        let raw = verifier
            .inputs
            .get(&lock.rpm.key())
            .with_context(|| format!("missing {name} initrd capture"))?
            .raw;
        kind.check_inventory(raw, lock.agent_package.is_some())?;
    }
    for (name, case, lock) in [
        ("project_a", &observed.project_a, a),
        ("project_b", &observed.project_b, b),
        ("leap", &observed.leap, &expected.leap),
        ("bootstrap", &observed.bootstrap, &expected.bootstrap),
        (
            "partial_tools",
            &observed.partial_tools,
            &expected.partial_tools,
        ),
        ("all_tools", &observed.all_tools, &expected.all_tools),
    ] {
        ensure!(
            !lock.guest_release.is_empty() && !lock.guest_release.chars().any(char::is_whitespace),
            "missing or invalid locked uname -r for {name}"
        );
        for digest in &lock.tool_suppliers {
            sha256(digest)?;
        }
        verifier
            .success(case, lock)
            .with_context(|| name.to_owned())?;
        if !matches!(name, "partial_tools" | "all_tools") {
            verifier.installed(name, case, &lock.guest_release)?;
        }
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

    let worker = &observed.project_a.attempt.worker;
    ensure!(
        expected.failures.len() == FailureKind::ALL.len()
            && observed.failures.len() == FailureKind::ALL.len(),
        "missing negative or recovery scenario"
    );
    let mut rejected_agents = HashSet::new();
    for kind in FailureKind::ALL {
        let lock = expected
            .failures
            .get(&kind)
            .with_context(|| format!("missing {kind:?} lock"))?;
        let case = observed
            .failures
            .get(&kind)
            .with_context(|| format!("missing {kind:?} failure/recovery"))?;
        ensure!(
            lock.boot.is_some() == kind.launched()
                && lock.agent_package.is_some() == kind.agent_negative()
                && lock.rpm.is_some() == (kind != FailureKind::KernelMissing),
            "{kind:?} has the wrong inputs or launch phase in its lock"
        );
        if let Some(rpm) = &lock.rpm {
            rpm.validate()?;
            if matches!(
                kind,
                FailureKind::BadPackage | FailureKind::CorruptInitrd | FailureKind::KernelWrongIsa
            ) {
                ensure!(
                    !verifier
                        .inputs
                        .keys()
                        .any(|(digest, _, _)| *digest == rpm.sha256),
                    "{kind:?} reuses a good RPM"
                );
            }
        }
        if let Some(agent) = &lock.agent_package {
            agent.validate_package("obsr-guest-agent")?;
            ensure!(
                !verifier.agents.contains_key(agent.sha256.as_str())
                    && rejected_agents.insert(&agent.sha256),
                "{kind:?} needs its own defective declared agent RPM"
            );
        }
        let sequence = verifier
            .project_failure(&case.failure, lock, kind, worker)
            .with_context(|| format!("{kind:?}"))?;
        ensure!(
            sequence < case.recovery.guest.sequence
                && &case.recovery.attempt.worker == worker
                && case.recovery.attempt.slot == case.failure.attempt.slot,
            "recovery must run on the same worker and slot after {kind:?} settled"
        );
        verifier
            .success(&case.recovery, b)
            .with_context(|| format!("recovery after {kind:?}"))?;
    }
    let unresolved = &observed.unresolved_agent;
    verifier.proof(&unresolved.ledger.proof)?;
    ensure!(
        unresolved.state == "unresolvable"
            && unresolved.diagnostic.contains("obsr-guest-agent")
            && unresolved.qemu_launches == 0
            && ledger_unassigned(&unresolved.ledger),
        "declared missing guest agent must be unresolvable, never use the embedded agent"
    );

    let modes: HashSet<_> = [
        &observed.project_a.guest,
        &observed.project_b.guest,
        &observed.leap.guest,
        &observed.bootstrap.guest,
        &observed.partial_tools.guest,
        &observed.all_tools.guest,
    ]
    .into_iter()
    .flat_map(|guest| {
        let mode = &guest.drivers;
        [mode.virtio_pci, mode.virtio_blk, mode.vsock, mode.ext4]
    })
    .collect();
    ensure!(
        modes.len() == 2,
        "no evidence of both built-in and module driver paths"
    );
    validate_reconnect(&mut verifier, &observed.reconnect, worker, b).context("reconnect")?;
    verifier.controls(expected, observed)?;
    verifier
        .local(&observed.local, &expected.leap, &expected.bootstrap)
        .context("local")?;
    Ok(())
}

fn ledger_unassigned(ledger: &Ledger) -> bool {
    ledger.assignments.is_empty()
        && ledger.finishes.is_empty()
        && ledger.requeues == 0
        && ledger.badhost_records == 0
        && ledger.sizing_retries == 0
        && ledger.training_samples == 0
}

fn check_case_header(
    expected: u32,
    observed: u32,
    locked_arch: Arch,
    host_arch: Arch,
    kind: CaptureKind,
) -> Result<()> {
    ensure!(
        expected == 3 && observed == 3,
        "expected project-only evidence version 3, got expected={expected} observed={observed}"
    );
    ensure!(
        locked_arch == host_arch,
        "lock and observed architecture disagree"
    );
    ensure!(
        kind == CaptureKind::Native,
        "replay samples are not native KVM enablement evidence"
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
    use super::*;
    use serde_json::Value;

    const X86: &str = include_str!("../../e2e/fixtures/native-kvm/replay-x86_64.json");
    const ARM: &str = include_str!("../../e2e/fixtures/native-kvm/replay-aarch64.json");

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Replay {
        version: u32,
        capture_kind: CaptureKind,
        provenance: String,
        arch: Arch,
        source_url: Option<String>,
        modprobe_required: bool,
        tools: BTreeMap<ToolName, Tool>,
        extraction: Extraction,
        early_tools: Value,
    }

    fn cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut archive = Vec::new();
        for (name, mode, bytes) in
            entries
                .iter()
                .copied()
                .chain([("TRAILER!!!", 0, b"".as_slice())])
        {
            let fields = [
                1,
                mode,
                0,
                0,
                1,
                0,
                bytes.len() as u32,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ];
            archive.extend_from_slice(b"070701");
            for value in fields {
                archive.extend_from_slice(format!("{value:08x}").as_bytes());
            }
            archive.extend_from_slice(name.as_bytes());
            archive.push(0);
            archive.resize(archive.len().next_multiple_of(4), 0);
            archive.extend_from_slice(bytes);
            archive.resize(archive.len().next_multiple_of(4), 0);
        }
        archive
    }

    fn replay(sample: Replay, arch: Arch, kind: InitrdCase) -> Result<()> {
        ensure!(
            sample.provenance.starts_with("Synthetic"),
            "replay provenance is not labeled"
        );
        let error = check_case_header(3, sample.version, arch, sample.arch, sample.capture_kind)
            .expect_err("replay must not satisfy the live gate");
        assert!(error.to_string().contains("replay samples"));
        let raw = RawInputs {
            rpm: Rpm {
                nevra: format!("kernel-obs-build-0:1-1.{}", arch.as_str()),
                repository: "replay/standard".into(),
                sha256: "f".repeat(64),
            },
            arch,
            source_url: sample.source_url,
            rpm_file: "synthetic/replay.rpm".into(),
            kernel_file: "synthetic/kernel".into(),
            initrd_file: "synthetic/initrd".into(),
            inventory_proof: "synthetic/lsinitrd".into(),
            modprobe_required: sample.modprobe_required,
            tools: sample.tools,
        };
        for (&name, tool) in &raw.tools {
            tool.closure(name, arch, false)?;
        }
        kind.check_inventory(&raw, false)?;
        let early = serde_json::to_vec(&sample.early_tools)?;
        let mut entries: Vec<(&str, u32, &[u8])> = vec![
            ("obsr", 0o040755, b""),
            ("obsr/early-tools", 0o100644, &early),
            ("obsr/profile", 0o100644, b"profile"),
            ("obsr/runner", 0o100755, b"agent"),
        ];
        if arch == Arch::Aarch64 {
            for name in [
                "obsr/tools",
                "obsr/tools/lib",
                "obsr/tools/root",
                "obsr/tools/root/etc",
                "obsr/tools/root/lib",
                "obsr/tools/root/usr",
                "obsr/tools/root/usr/sbin",
            ] {
                entries.push((name, 0o040755, b""));
            }
            entries.extend([
                (
                    "obsr/tools/root/usr/sbin/mkfs.ext4",
                    0o100755,
                    b"mkfs".as_slice(),
                ),
                (
                    "obsr/tools/root/lib/ld-linux-aarch64.so.1",
                    0o100755,
                    b"loader".as_slice(),
                ),
                ("obsr/tools/lib/libc.so.6", 0o100644, b"libc".as_slice()),
                (
                    "obsr/tools/root/etc/mke2fs.conf",
                    0o100644,
                    b"config".as_slice(),
                ),
            ]);
        }
        let overlay = cpio(&entries);
        let suppliers = BTreeSet::from(["a".repeat(64), "b".repeat(64)]);
        check_material(
            &raw,
            &sample.extraction,
            Some(&suppliers),
            &overlay_entries(&overlay)?,
            &early,
        )?;
        if arch == Arch::Aarch64 {
            let error = check_material(
                &raw,
                &sample.extraction,
                Some(&BTreeSet::new()),
                &overlay_entries(&overlay)?,
                &early,
            )
            .expect_err("unlocked provider RPM must fail even with identical overlay bytes");
            assert!(error.to_string().contains("locked supplying RPM"));
        }
        entries.push(("obsr/tools/unneeded", 0o100644, b"extraneous"));
        let extra = cpio(&entries);
        let error = check_material(
            &raw,
            &sample.extraction,
            Some(&suppliers),
            &overlay_entries(&extra)?,
            &early,
        )
        .expect_err("unneeded overlay member must fail");
        assert!(error.to_string().contains("overlay adds files outside"));
        Ok(())
    }

    #[test]
    fn replay_both_architectures_checks_tool_availability_and_exact_overlay() -> Result<()> {
        replay(
            serde_json::from_str(X86)?,
            Arch::X86_64,
            InitrdCase::AllTools,
        )?;
        replay(
            serde_json::from_str(ARM)?,
            Arch::Aarch64,
            InitrdCase::PartialTools,
        )
    }

    #[test]
    fn stock_leap_with_both_tools_needs_no_extraction() -> Result<()> {
        replay(serde_json::from_str(X86)?, Arch::X86_64, InitrdCase::Leap)?;
        let mut builtin: Replay = serde_json::from_str(X86)?;
        builtin.modprobe_required = false;
        builtin.early_tools = serde_json::json!({"mkfs_ext4": "/sbin/mkfs.ext4"});
        replay(builtin, Arch::X86_64, InitrdCase::Leap)
    }

    #[test]
    fn controlled_partial_tools_requires_both_tools_but_supplies_exactly_one() -> Result<()> {
        let mut no_tools: Replay = serde_json::from_str(ARM)?;
        let modprobe = no_tools
            .tools
            .remove(&ToolName::Modprobe)
            .context("partial replay must contain modprobe")?;
        let mut only_mkfs_required: Replay = serde_json::from_str(ARM)?;
        only_mkfs_required.modprobe_required = false;
        for sample in [no_tools, only_mkfs_required, serde_json::from_str(X86)?] {
            let arch = sample.arch;
            let error = replay(sample, arch, InitrdCase::PartialTools)
                .expect_err("not a controlled partially complete initrd");
            assert!(error.to_string().contains("exactly one usable tool"));
        }
        let mut shadows_modprobe: Replay = serde_json::from_str(ARM)?;
        shadows_modprobe
            .extraction
            .tools
            .insert(ToolName::Modprobe, modprobe);
        let error = replay(shadows_modprobe, Arch::Aarch64, InitrdCase::PartialTools)
            .expect_err("supplementing must not replace a usable initrd tool");
        assert!(
            error
                .to_string()
                .contains("extract only unavailable initrd tools")
        );
        Ok(())
    }

    #[test]
    fn installed_but_unusable_tool_is_not_equivalent_to_tool_absence() -> Result<()> {
        for (replacement, evidence, error) in [
            ("cycle", "/usr/bin/kmod", "cyclic link"),
            ("mode", "/usr/bin/kmod", "not executable"),
            ("arch", "/usr/bin/kmod", "wrong ISA"),
            (
                "transitive",
                "/lib64/libc.so.6",
                "missing ELF dependency libbroken.so.0",
            ),
        ] {
            let mut bad: Value = serde_json::from_str(X86)?;
            let modprobe = &mut bad["tools"]["modprobe"];
            match replacement {
                "cycle" => modprobe["links"][evidence] = Value::from("/sbin/modprobe"),
                "mode" => modprobe["files"][evidence]["mode"] = Value::from(33188),
                "arch" => modprobe["files"][evidence]["isa"] = Value::from("aarch64"),
                _ => modprobe["files"][evidence]["needed"] = serde_json::json!(["libbroken.so.0"]),
            }
            let bad: Replay = serde_json::from_value(bad)?;
            let result =
                bad.tools[&ToolName::Modprobe].closure(ToolName::Modprobe, bad.arch, false);
            assert!(
                matches!(result, Err(cause) if cause.to_string().contains(error)),
                "{replacement}"
            );
        }
        Ok(())
    }

    #[test]
    fn bad_overlay_never_shadows_raw_initrd() {
        for (name, expected) in [
            ("usr/sbin/modprobe", "overwrites project path"),
            ("obsr/../init", "overwrites project path"),
        ] {
            let archive = cpio(&[(name, 0o100755, b"wrong")]);
            let result = overlay_entries(&archive);
            assert!(matches!(result, Err(error) if error.to_string().contains(expected)));
        }
        let archive = cpio(&[("obsr/runner", 0o100755, b"agent")]);
        assert!(overlay_entries(&archive[..archive.len() - 2]).is_err());
    }

    #[test]
    fn rejects_v2_before_admitting_a_native_case() {
        let error = check_case_header(2, 2, Arch::X86_64, Arch::X86_64, CaptureKind::Native)
            .expect_err("v2 fixed/runner evidence cannot pass v3");
        assert!(error.to_string().contains("version 3"));
    }

    #[test]
    fn a_second_terminal_event_is_not_idempotent_replay() -> Result<()> {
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
            proof: "synthetic/ledger".into(),
        };
        final_settlement(id, &ledger, Outcome::Failed, Some(Stage::Handshake))?;
        ledger.finishes.push(finish());
        assert!(final_settlement(id, &ledger, Outcome::Failed, Some(Stage::Handshake)).is_err());
        Ok(())
    }
}
