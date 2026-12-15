//! Wire types for a source service runner's storage attempt.

use obsr_model::service::{ServiceMark, ServicePlan, ServiceRunId};
use obsr_model::types::{Attempt, FileName, Md5, PackageName, ProjectName, Rev, Sha256, SrcMd5};
use serde::{Deserialize, Serialize};

/// Maximum JSON body size for source service manifests and finish requests.
pub const MAX_SERVICE_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Identifies the claimed run, queue task and attempt in a runner route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceAttempt {
    /// The persisted source service run ID.
    pub run_id: ServiceRunId,
    /// The queue task ID assigned to the run.
    pub task_id: i64,
    /// The attempt number issued by the queue.
    pub attempt: Attempt,
}

/// Frozen input identity echoed on every transfer after manifest retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInput {
    /// Digest of the original numbered revision.
    pub srcmd5: SrcMd5,
    /// Marker under which the finished service tree will be published.
    pub mark: ServiceMark,
    /// Digest of the frozen service plan.
    pub plan_digest: Sha256,
    /// Exact linked input tree before services, if the source is linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsrcmd5: Option<SrcMd5>,
}

/// Describes the plan and source revision a runner is authorized to process.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceManifest {
    /// Frozen identity required by subsequent transfers.
    pub input: ServiceInput,
    /// Project owning the source revision.
    pub project: ProjectName,
    /// Package owning the source revision.
    pub package: PackageName,
    /// The numbered revision being processed.
    pub rev: Rev,
    /// Ordered frozen steps. An output's index refers to its position in this plan.
    pub plan: ServicePlan,
}

impl std::fmt::Debug for ServiceManifest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceManifest")
            .field("input", &self.input)
            .field("project", &self.project)
            .field("package", &self.package)
            .field("rev", &self.rev)
            .finish_non_exhaustive()
    }
}

/// Storage-verified metadata for one output file staged by a service step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceOutputFile {
    /// Zero-based index in the frozen plan.
    pub step: usize,
    /// The filename as emitted by the step, before storage adds the current
    /// program's prefix. Chained outputs can already carry an earlier `_service:` prefix.
    pub name: FileName,
    /// Size in bytes.
    pub size: u64,
    /// Content-addressing checksum computed by storage.
    pub md5: Md5,
    /// Integrity checksum computed by storage.
    pub sha256: Sha256,
}

/// The frozen input and result to settle for the attempt named by the URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFinishRequest {
    /// Project from the manifest, checked against the original run's shard and package ID.
    pub project: ProjectName,
    /// Package from the manifest, checked against the original run's package ID.
    pub package: PackageName,
    /// Frozen identity from the manifest.
    pub input: ServiceInput,
    /// Terminal result of the execution.
    pub outcome: ServiceFinishOutcome,
}

/// The output manifest or a failure category without runner diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceFinishOutcome {
    /// Settle a successful attempt, verifying the complete declared file set.
    Succeeded {
        /// Receipts returned by storage for every staged output.
        files: Vec<ServiceOutputFile>,
    },
    /// Settle a failed attempt without publishing generated files.
    Failed {
        /// Sanitized failure category.
        reason: ServiceFailure,
    },
}

/// Source service failure categories safe to persist and return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceFailure {
    /// The runner or one of its dependencies could not perform the operation.
    Infrastructure,
    /// The source or service parameters could not be processed.
    InvalidInput,
    /// The requested operation violated runner policy.
    Policy,
    /// Input or output failed integrity verification.
    Verification,
    /// Execution exceeded a configured resource limit.
    Limit,
}
