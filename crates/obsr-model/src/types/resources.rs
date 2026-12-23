//! Resource accounting, isolation policy, and telemetry shared by build services.

use std::{collections::BTreeSet, fmt, num::NonZeroU32, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::enums::BuildOutcome;

/// Resources accounted against a worker's capacity.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceVector {
    /// CPU in thousandths of a core.
    pub cpu_millis: u64,
    /// Memory in bytes.
    pub memory_bytes: u64,
    /// Disk space in bytes.
    pub disk_bytes: u64,
}

/// Resources allocated to a single build attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceGrant {
    /// Amount charged to the capacity ledger.
    pub charged: ResourceVector,
    /// Build parallelism (`-j`).
    pub jobs: u32,
    /// Runtime CPU ceiling, which may exceed the charge.
    pub cpu_limit_millis: u64,
}

/// Isolation technology actually executing a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionClass {
    /// A KVM guest.
    Kvm,
    /// A Kata guest.
    Kata,
    /// A container without a guest VM.
    Container,
}

impl ExecutionClass {
    /// Returns the exact spelling used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Kata => "kata",
            Self::Container => "container",
        }
    }
}

/// The supplied execution class is not a supported wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid execution class, expected kvm, kata, or container")]
pub struct InvalidExecutionClass;

impl FromStr for ExecutionClass {
    type Err = InvalidExecutionClass;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "kvm" => Ok(Self::Kvm),
            "kata" => Ok(Self::Kata),
            "container" => Ok(Self::Container),
            _ => Err(InvalidExecutionClass),
        }
    }
}

/// Why no worker matches a scheduled job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    /// No worker is available for the job's architecture.
    NoWorker,
    /// No worker meets the minimum isolation policy.
    Isolation,
    /// No worker is in the required pool.
    WorkerPool,
    /// No worker provides the required capabilities.
    Capabilities,
    /// No worker has enough capacity for this build.
    Capacity,
    /// Each requirement is met separately, but no single worker meets them all.
    Combined,
}

impl WaitReason {
    /// Returns the exact spelling used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoWorker => "no_worker",
            Self::Isolation => "isolation",
            Self::WorkerPool => "worker_pool",
            Self::Capabilities => "capabilities",
            Self::Capacity => "capacity",
            Self::Combined => "combined",
        }
    }
}

/// The supplied wait reason is not a supported wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid build wait reason")]
pub struct InvalidWaitReason;

impl FromStr for WaitReason {
    type Err = InvalidWaitReason;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "no_worker" => Ok(Self::NoWorker),
            "isolation" => Ok(Self::Isolation),
            "worker_pool" => Ok(Self::WorkerPool),
            "capabilities" => Ok(Self::Capabilities),
            "capacity" => Ok(Self::Capacity),
            "combined" => Ok(Self::Combined),
            _ => Err(InvalidWaitReason),
        }
    }
}

/// Minimum isolation, ordered from least to most restrictive.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsolationPolicy {
    /// Any supported execution technology.
    Any,
    /// A guest VM, whether KVM or Kata.
    #[default]
    Vm,
    /// A KVM guest only.
    Kvm,
}

impl IsolationPolicy {
    /// Whether an executor satisfies this policy without lowering isolation.
    #[must_use]
    pub const fn admits(self, execution_class: ExecutionClass) -> bool {
        match self {
            Self::Any => true,
            Self::Vm => matches!(execution_class, ExecutionClass::Kvm | ExecutionClass::Kata),
            Self::Kvm => matches!(execution_class, ExecutionClass::Kvm),
        }
    }

    /// Returns the exact spelling used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Vm => "vm",
            Self::Kvm => "kvm",
        }
    }
}

/// The supplied isolation policy is not a supported wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid isolation policy, expected any, vm, or kvm")]
pub struct InvalidIsolationPolicy;

impl FromStr for IsolationPolicy {
    type Err = InvalidIsolationPolicy;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "any" => Ok(Self::Any),
            "vm" => Ok(Self::Vm),
            "kvm" => Ok(Self::Kvm),
            _ => Err(InvalidIsolationPolicy),
        }
    }
}

/// Resource failure classification, including evidence strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// Memory exhaustion confirmed by trusted evidence.
    MemoryStrong,
    /// Suspected memory exhaustion based on log evidence.
    MemoryWeak,
    /// Disk exhaustion corroborated by trusted usage or eviction evidence.
    DiskStrong,
    /// Suspected disk exhaustion based on log evidence.
    DiskWeak,
    /// A failure suspected to depend on build parallelism.
    SuspectedRace,
    /// No resource failure inferred.
    Other,
}

impl FailureClass {
    /// Returns the exact spelling used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryStrong => "memory_strong",
            Self::MemoryWeak => "memory_weak",
            Self::DiskStrong => "disk_strong",
            Self::DiskWeak => "disk_weak",
            Self::SuspectedRace => "suspected_race",
            Self::Other => "other",
        }
    }
}

/// The supplied failure class is not a supported wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid resource failure class")]
pub struct InvalidFailureClass;

impl FromStr for FailureClass {
    type Err = InvalidFailureClass;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "memory_strong" => Ok(Self::MemoryStrong),
            "memory_weak" => Ok(Self::MemoryWeak),
            "disk_strong" => Ok(Self::DiskStrong),
            "disk_weak" => Ok(Self::DiskWeak),
            "suspected_race" => Ok(Self::SuspectedRace),
            "other" => Ok(Self::Other),
            _ => Err(InvalidFailureClass),
        }
    }
}

/// Retry budget consumed across attempts of the same job.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RetryState {
    /// Resource retries already taken, excluding a race retry.
    pub resource_retries: u8,
    /// Whether weak evidence has already triggered a resource retry.
    pub weak_used: bool,
    /// Whether a suspected race has already triggered a retry.
    pub race_used: bool,
}

/// The decision made after a failed build attempt.
///
/// Reasons are visible to project readers. Do not include raw build logs,
/// telemetry evidence, worker identifiers, or other project or package names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FailureResolution {
    /// Requeue the build with revised resource bounds.
    Retry {
        /// Budget consumed, including this retry.
        state: RetryState,
        /// Minimum resources for the next attempt.
        floor: ResourceVector,
        /// Maximum build parallelism for the next attempt.
        jobs_cap: NonZeroU32,
        /// Reader-safe explanation for retrying.
        reason: String,
    },
    /// Accept the failed result without a resource retry.
    Stop {
        /// Reader-safe explanation for stopping.
        reason: String,
    },
}

impl FailureResolution {
    /// Upper bound on a reason in bytes, after NUL removal.
    pub const MAX_REASON_BYTES: usize = 256;

    /// Removes NULs and truncates the reason at a UTF-8 boundary before storage.
    ///
    /// This does not redact confidential content.
    pub fn normalize(&mut self) {
        let reason = match self {
            Self::Retry { reason, .. } | Self::Stop { reason } => reason,
        };
        normalize_text(reason, Self::MAX_REASON_BYTES);
    }
}

/// Per-pool adaptive sizing rollout mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizingMode {
    /// Collect telemetry without pricing.
    #[default]
    Off,
    /// Price and record recommendations without changing the grant.
    Shadow,
    /// Apply recommendations for enabled dimensions.
    Enforce,
}

impl SizingMode {
    /// Returns the exact spelling used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }
}

/// Untrusted observations for a completed attempt. An absent metric means unknown.
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceTelemetry {
    /// Main build wall-clock time in milliseconds.
    pub main_wall_ms: Option<u64>,
    /// CPU time used by the main build in milliseconds.
    pub main_cpu_ms: Option<u64>,
    /// Setup wall-clock time in milliseconds.
    pub setup_ms: Option<u64>,
    /// Post-build wall-clock time in milliseconds.
    pub post_ms: Option<u64>,
    /// Peak sampled unreclaimable working set in bytes.
    pub working_set_peak: Option<u64>,
    /// Peak total memory in bytes, including reclaimable cache.
    pub memory_peak: Option<u64>,
    /// Peak disk use in bytes.
    pub disk_peak: Option<u64>,
    /// Number of OOM kills observed during the attempt.
    pub oom_kills: Option<u64>,
    /// Collection details that may not be available on every executor.
    pub metadata: Option<TelemetryMetadata>,
    /// Reported failure classification, not an authorization input.
    pub failure_class: Option<FailureClass>,
    /// Collection quality, when known.
    pub quality: Option<i16>,
    /// Recipe format, including for attempts without a grant record.
    pub recipe_type: Option<String>,
    /// Execution technology, including for attempts without a grant record.
    pub execution_class: Option<ExecutionClass>,
    /// Supporting evidence. Normalize before storage and never log verbatim.
    pub evidence: Option<String>,
}

impl fmt::Debug for ResourceTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceTelemetry")
            .field("main_wall_ms", &self.main_wall_ms)
            .field("main_cpu_ms", &self.main_cpu_ms)
            .field("setup_ms", &self.setup_ms)
            .field("post_ms", &self.post_ms)
            .field("working_set_peak", &self.working_set_peak)
            .field("memory_peak", &self.memory_peak)
            .field("disk_peak", &self.disk_peak)
            .field("oom_kills", &self.oom_kills)
            .field("metadata", &self.metadata)
            .field("failure_class", &self.failure_class)
            .field("quality", &self.quality)
            .field("execution_class", &self.execution_class)
            .field("has_evidence", &self.evidence.is_some())
            .finish_non_exhaustive()
    }
}

impl ResourceTelemetry {
    /// Upper bound on evidence in bytes, after NUL removal.
    pub const MAX_EVIDENCE_BYTES: usize = 4096;

    /// Upper bound on an executor-supplied recipe format name in bytes.
    pub const MAX_RECIPE_TYPE_BYTES: usize = 64;

    /// Drops metrics that cannot fit in a signed 64-bit column and sanitizes untrusted text.
    pub fn normalize(&mut self) {
        normalize_metrics([
            &mut self.main_wall_ms,
            &mut self.main_cpu_ms,
            &mut self.setup_ms,
            &mut self.post_ms,
            &mut self.working_set_peak,
            &mut self.memory_peak,
            &mut self.disk_peak,
            &mut self.oom_kills,
        ]);
        if let Some(metadata) = &mut self.metadata {
            normalize_metrics([
                &mut metadata.setup_cpu_ms,
                &mut metadata.post_cpu_ms,
                &mut metadata.sampling_interval_ms,
                &mut metadata.sample_count,
                &mut metadata.cpu_psi_some_us,
                &mut metadata.memory_psi_some_us,
                &mut metadata.memory_psi_full_us,
                &mut metadata.io_psi_some_us,
                &mut metadata.io_psi_full_us,
            ]);
        }
        if let Some(evidence) = &mut self.evidence {
            normalize_text(evidence, Self::MAX_EVIDENCE_BYTES);
        }
        if let Some(recipe_type) = &mut self.recipe_type {
            normalize_text(recipe_type, Self::MAX_RECIPE_TYPE_BYTES);
        }
    }
}

fn normalize_metrics<const N: usize>(metrics: [&mut Option<u64>; N]) {
    for metric in metrics {
        if metric.is_some_and(|value| i64::try_from(value).is_err()) {
            *metric = None;
        }
    }
}

fn normalize_text(text: &mut String, max_bytes: usize) {
    text.retain(|ch| ch != '\0');
    if text.len() > max_bytes {
        text.truncate(text.floor_char_boundary(max_bytes));
    }
}

/// Optional collection metadata and measurements beyond the core profile inputs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryMetadata {
    /// Setup CPU time in milliseconds.
    pub setup_cpu_ms: Option<u64>,
    /// Post-build CPU time in milliseconds.
    pub post_cpu_ms: Option<u64>,
    /// Configured interval between samples, in milliseconds.
    pub sampling_interval_ms: Option<u64>,
    /// Number of samples actually collected.
    pub sample_count: Option<u64>,
    /// CPU partial-stall pressure during the attempt, in microseconds.
    pub cpu_psi_some_us: Option<u64>,
    /// Memory partial-stall pressure during the attempt, in microseconds.
    pub memory_psi_some_us: Option<u64>,
    /// Memory full-stall pressure during the attempt, in microseconds.
    pub memory_psi_full_us: Option<u64>,
    /// I/O partial-stall pressure during the attempt, in microseconds.
    pub io_psi_some_us: Option<u64>,
    /// I/O full-stall pressure during the attempt, in microseconds.
    pub io_psi_full_us: Option<u64>,
    /// Signals observed in logs, not independently trusted proof of failure.
    pub log_features: Option<TelemetryLogFeatures>,
}

/// Structured indicators inferred from build logs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryLogFeatures {
    /// Whether logs contained kernel OOM text.
    pub kernel_oom: Option<bool>,
    /// Whether logs contained a disk-full signature.
    pub enospc: Option<bool>,
    /// Whether logs contained a suspected parallelism-related failure signature.
    pub suspected_race: Option<bool>,
}

/// A compact completed-attempt sample retained so a package profile can be rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSample {
    /// Build job whose attempt was observed.
    pub job_id: i64,
    /// Attempt within the build job.
    pub attempt: i32,
    /// Recipe format.
    pub recipe_type: String,
    /// Isolation technology used for the build.
    pub execution_class: ExecutionClass,
    /// Package version and release, when known.
    pub versrel: Option<String>,
    /// Final outcome of this attempt.
    pub outcome: BuildOutcome,
    /// Resource failure classification, when available.
    pub failure_class: Option<FailureClass>,
    /// Actual grant, if recorded. A static attempt may not have one.
    pub grant: Option<ResourceGrant>,
    /// Main build wall-clock time in milliseconds.
    pub main_wall_ms: Option<u64>,
    /// CPU time used by the main build in milliseconds.
    pub main_cpu_ms: Option<u64>,
    /// Setup time in milliseconds.
    pub setup_ms: Option<u64>,
    /// Post-build time in milliseconds.
    pub post_ms: Option<u64>,
    /// Peak sampled unreclaimable working set in bytes.
    pub working_set_peak: Option<u64>,
    /// Peak total memory in bytes, including reclaimable cache.
    pub memory_peak: Option<u64>,
    /// Peak disk use in bytes.
    pub disk_peak: Option<u64>,
    /// Number of OOM kills observed during the attempt.
    pub oom_kills: Option<u64>,
    /// Collection quality, when known.
    pub quality: Option<i16>,
}

/// Learned sizing parameters and the recent samples from which they were derived.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceProfile {
    /// Version of the fitting algorithm.
    pub model_version: i32,
    /// Recent attempt samples in profile order.
    pub samples: Vec<ProfileSample>,
    /// Estimated serial duration in milliseconds.
    pub serial_ms: Option<f64>,
    /// Estimated parallel work in core-milliseconds.
    pub parallel_ms: Option<f64>,
    /// Estimated job-independent memory cost in bytes.
    pub mem_base: Option<f64>,
    /// Estimated extra memory per build job in bytes.
    pub mem_per_job: Option<f64>,
    /// Estimated disk requirement in bytes.
    pub disk_bound: Option<f64>,
    /// Memory lower bound learned from failures, in bytes.
    pub mem_floor: Option<u64>,
    /// Parallelism ceiling learned from race-related failures.
    pub race_cap: Option<u32>,
    /// Confidence in the estimate, when available.
    pub confidence: Option<f64>,
}

/// Explanation of a sizing recommendation retained with the grant.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizingDecision {
    /// Snapshot of the inputs used to make the recommendation.
    pub inputs: serde_json::Value,
    /// Human-readable sizing reasons and binding constraints.
    pub reasons: Vec<String>,
}

/// Attempt-scoped grant used for resume, history, and telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// Attempt to which this record applies.
    pub attempt: i32,
    /// Worker pool used to select the rollout mode at assignment time.
    pub pool: String,
    /// Pool rollout mode at assignment time.
    pub mode: SizingMode,
    /// Grant actually assigned to the executor.
    pub actual: ResourceGrant,
    /// Recommendation calculated but not applied as the actual grant.
    pub shadow: Option<ResourceGrant>,
    /// Explanation of the recommendation, when available.
    pub decision: Option<SizingDecision>,
    /// Recipe format.
    pub recipe_type: String,
    /// Isolation technology used for the attempt.
    pub execution_class: ExecutionClass,
}

/// Explicit resource restrictions attached to a project or package.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourcePolicy {
    /// An explicit minimum isolation; no value leaves this level unspecified.
    pub isolation_policy: Option<IsolationPolicy>,
    /// Required worker pool, if specified.
    pub worker_pool: Option<String>,
    /// Capabilities the executor must provide.
    pub capabilities: BTreeSet<String>,
    /// Hard upper bound on `-j`.
    pub max_jobs: Option<u32>,
    /// Hard CPU limit in thousandths of a core.
    pub cap_cpu: Option<u64>,
    /// Hard memory limit in bytes.
    pub cap_memory: Option<u64>,
    /// Hard disk limit in bytes.
    pub cap_disk: Option<u64>,
}

/// Admission and hard limits after combining project and package policy.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    /// Minimum required isolation, defaulting to VM if neither level specifies it.
    pub isolation_policy: IsolationPolicy,
    /// Required worker pool; the package can override the project.
    pub worker_pool: Option<String>,
    /// Union of required worker capabilities.
    pub capabilities: BTreeSet<String>,
    /// Lowest specified `-j` ceiling.
    pub max_jobs: Option<u32>,
    /// Lowest specified CPU limit in thousandths of a core.
    pub cap_cpu: Option<u64>,
    /// Lowest specified memory limit in bytes.
    pub cap_memory: Option<u64>,
    /// Lowest specified disk limit in bytes.
    pub cap_disk: Option<u64>,
}

impl EffectivePolicy {
    /// Combines explicit restrictions before applying the default isolation.
    #[must_use]
    pub fn merge(project: Option<&ResourcePolicy>, package: Option<&ResourcePolicy>) -> Self {
        let policies = || project.into_iter().chain(package);
        let capabilities = match (project, package) {
            (Some(project), Some(package)) => project
                .capabilities
                .union(&package.capabilities)
                .cloned()
                .collect(),
            (Some(policy), None) | (None, Some(policy)) => policy.capabilities.clone(),
            (None, None) => BTreeSet::new(),
        };
        Self {
            isolation_policy: policies()
                .filter_map(|policy| policy.isolation_policy)
                .max()
                .unwrap_or_default(),
            worker_pool: package
                .and_then(|policy| policy.worker_pool.as_ref())
                .or_else(|| project.and_then(|policy| policy.worker_pool.as_ref()))
                .cloned(),
            capabilities,
            max_jobs: policies().filter_map(|policy| policy.max_jobs).min(),
            cap_cpu: policies().filter_map(|policy| policy.cap_cpu).min(),
            cap_memory: policies().filter_map(|policy| policy.cap_memory).min(),
            cap_disk: policies().filter_map(|policy| policy.cap_disk).min(),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn wait_reason_wire_roundtrip() {
        for (reason, value) in [
            (WaitReason::NoWorker, "no_worker"),
            (WaitReason::Isolation, "isolation"),
            (WaitReason::WorkerPool, "worker_pool"),
            (WaitReason::Capabilities, "capabilities"),
            (WaitReason::Capacity, "capacity"),
            (WaitReason::Combined, "combined"),
        ] {
            assert_eq!(reason.as_str(), value);
            assert_eq!(value.parse::<WaitReason>(), Ok(reason));
            let json = serde_json::to_string(&reason).unwrap();
            assert_eq!(json, format!("\"{value}\""));
            assert_eq!(serde_json::from_str::<WaitReason>(&json).unwrap(), reason);
        }
        assert_eq!("unknown".parse::<WaitReason>(), Err(InvalidWaitReason));
    }

    #[test]
    fn failure_resolution_normalizes_reasons_and_requires_nonzero_jobs_cap() {
        let reason = format!("\0{}é", "a".repeat(255));
        let mut retry = FailureResolution::Retry {
            state: RetryState::default(),
            floor: ResourceVector::default(),
            jobs_cap: NonZeroU32::MIN,
            reason: reason.clone(),
        };
        let mut stop = FailureResolution::Stop { reason };
        retry.normalize();
        stop.normalize();
        let mut retry = serde_json::to_value(retry).unwrap();
        assert_eq!(retry["action"], "retry");
        assert_eq!(retry["reason"], "a".repeat(255));
        assert_eq!(
            serde_json::to_value(stop).unwrap(),
            serde_json::json!({"action": "stop", "reason": "a".repeat(255)})
        );
        retry["jobs_cap"] = 0.into();
        assert!(serde_json::from_value::<FailureResolution>(retry).is_err());
    }

    #[test]
    fn explicit_any_is_not_overridden_by_an_unspecified_level() {
        let project = ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            ..ResourcePolicy::default()
        };
        let package = ResourcePolicy::default();
        assert!(
            EffectivePolicy::merge(Some(&project), Some(&package))
                .isolation_policy
                .admits(ExecutionClass::Container)
        );
        let default = EffectivePolicy::merge(None, Some(&package)).isolation_policy;
        assert!(default.admits(ExecutionClass::Kvm));
        assert!(default.admits(ExecutionClass::Kata));
        assert!(!default.admits(ExecutionClass::Container));
    }

    #[test]
    fn package_pool_overrides_but_project_capabilities_and_limits_still_apply() {
        let project = ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Vm),
            worker_pool: Some("project".into()),
            capabilities: BTreeSet::from(["gpu".into(), "avx512".into()]),
            max_jobs: Some(8),
            cap_cpu: Some(9_000),
            cap_memory: Some(8 << 30),
            ..ResourcePolicy::default()
        };
        let package = ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Kvm),
            worker_pool: Some("package".into()),
            capabilities: BTreeSet::from(["avx512".into(), "x86-64-v3".into()]),
            max_jobs: Some(16),
            cap_cpu: Some(4_000),
            cap_disk: Some(20 << 30),
            ..ResourcePolicy::default()
        };
        let merged = EffectivePolicy::merge(Some(&project), Some(&package));
        assert_eq!(merged.worker_pool.as_deref(), Some("package"));
        assert!(!merged.isolation_policy.admits(ExecutionClass::Kata));
        assert!(merged.isolation_policy.admits(ExecutionClass::Kvm));
        assert_eq!(
            merged.capabilities,
            BTreeSet::from(["gpu".into(), "avx512".into(), "x86-64-v3".into()])
        );
        assert_eq!(merged.max_jobs, Some(8));
        assert_eq!(merged.cap_cpu, Some(4_000));
        assert_eq!(merged.cap_memory, Some(8 << 30));
        assert_eq!(merged.cap_disk, Some(20 << 30));
    }

    proptest! {
        #[test]
        fn tightening_explicit_package_isolation_cannot_add_an_executor(
            project in isolation(),
            package in isolation(),
            added in isolation(),
        ) {
            let project = ResourcePolicy {
                isolation_policy: Some(project),
                ..ResourcePolicy::default()
            };
            let mut package = ResourcePolicy {
                isolation_policy: Some(package),
                ..ResourcePolicy::default()
            };
            let before = EffectivePolicy::merge(Some(&project), Some(&package));
            package.isolation_policy = package.isolation_policy.max(Some(added));
            let after = EffectivePolicy::merge(Some(&project), Some(&package));
            for class in [ExecutionClass::Kvm, ExecutionClass::Kata, ExecutionClass::Container] {
                prop_assert!(!after.isolation_policy.admits(class) || before.isolation_policy.admits(class));
            }
        }
    }

    fn isolation() -> impl Strategy<Value = IsolationPolicy> {
        prop_oneof![
            Just(IsolationPolicy::Any),
            Just(IsolationPolicy::Vm),
            Just(IsolationPolicy::Kvm),
        ]
    }

    #[test]
    fn telemetry_drops_unstorable_metrics_without_turning_unknown_into_zero() {
        let max = u64::try_from(i64::MAX).expect("positive maximum");
        let mut telemetry = ResourceTelemetry {
            main_wall_ms: Some(max + 1),
            main_cpu_ms: Some(max),
            memory_peak: Some(0),
            oom_kills: Some(u64::MAX),
            metadata: Some(TelemetryMetadata {
                sample_count: Some(u64::MAX),
                sampling_interval_ms: Some(1000),
                ..TelemetryMetadata::default()
            }),
            ..ResourceTelemetry::default()
        };
        telemetry.normalize();
        assert_eq!(telemetry.main_wall_ms, None);
        assert_eq!(telemetry.main_cpu_ms, Some(max));
        assert_eq!(telemetry.working_set_peak, None);
        assert_eq!(telemetry.memory_peak, Some(0));
        assert_eq!(telemetry.oom_kills, None);
        let metadata = telemetry.metadata.expect("keep valid metadata");
        assert_eq!(metadata.sample_count, None);
        assert_eq!(metadata.sampling_interval_ms, Some(1000));
    }

    #[test]
    fn telemetry_bounds_text_at_utf8_boundaries_and_keeps_evidence_out_of_debug() {
        let prefix = "a".repeat(ResourceTelemetry::MAX_EVIDENCE_BYTES - 1);
        let mut telemetry = ResourceTelemetry {
            evidence: Some(format!("\0{prefix}é")),
            recipe_type: Some(format!("rp\0m{}", "é".repeat(40))),
            ..ResourceTelemetry::default()
        };
        assert!(!format!("{telemetry:?}").contains(&prefix));
        telemetry.normalize();
        assert_eq!(telemetry.evidence.as_deref(), Some(prefix.as_str()));
        assert_eq!(
            telemetry.recipe_type.as_deref(),
            Some(format!("rpm{}", "é".repeat(30)).as_str())
        );
        assert!(!format!("{telemetry:#?}").contains(&prefix));
    }
}
