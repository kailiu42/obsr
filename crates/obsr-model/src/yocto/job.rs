//! Stored Yocto job specifications and untrusted build result reports.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::download::mirror_path;
use super::{
    LayerPath, MAX_CONF_BYTES, MAX_TARGETS, YoctoRelease, YoctoSchemaVersion, is_layer_path,
};
use crate::scm::CommitSha;
use crate::types::{MultibuildName, ProjectName, Sha256};

/// Immutable execution inputs persisted with a Yocto build job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoJobSpec {
    /// Numeric job specification version.
    pub version: YoctoSchemaVersion,
    /// Stored plan the job executes.
    pub plan_id: i64,
    /// How the scheduler grouped the plan's units for execution.
    pub mode: YoctoJobMode,
    /// The scheduler's reason for selecting the execution mode, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_reason: Option<YoctoModeReason>,
    /// Pinned context required for dispatch; absent on older persisted jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<YoctoExecution>,
    /// Pinned cache objects available to this job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<YoctoInputRef>,
    /// BitBake PNs for which the job must ignore existing sstate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_sstate: Vec<String>,
}

impl YoctoJobSpec {
    /// Checks execution inputs before persisting a new job.
    ///
    /// # Errors
    ///
    /// Rejects missing execution and invalid limits or cache references.
    pub fn validate(&self) -> Result<(), YoctoJobSpecError> {
        let execution = self
            .execution
            .as_ref()
            .ok_or(YoctoJobSpecError::Execution)?;
        if !execution
            .executor_image
            .strip_prefix("sha256:")
            .is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(YoctoJobSpecError::ExecutorImage);
        }
        if !(1..=MAX_TARGETS).contains(&execution.targets.len()) {
            return Err(YoctoJobSpecError::Targets);
        }
        if execution.local_conf.len() > MAX_CONF_BYTES {
            return Err(YoctoJobSpecError::LocalConf);
        }
        if execution.domain_chain.is_empty() || execution.domain_chain.iter().any(|&id| id <= 0) {
            return Err(YoctoJobSpecError::DomainChain);
        }
        if execution.bitbake.snapshot_id <= 0
            || execution.layers.iter().any(|layer| layer.snapshot_id <= 0)
        {
            return Err(YoctoJobSpecError::Snapshot);
        }
        let mut mirror_paths = BTreeSet::new();
        for input in &self.inputs {
            if !execution.domain_chain.contains(&input.domain) {
                return Err(YoctoJobSpecError::Input);
            }
            if input.kind == YoctoInputKind::Download {
                let path =
                    mirror_path(&input.path).map_err(|_| YoctoJobSpecError::DownloadInput)?;
                if !mirror_paths.insert(path) {
                    return Err(YoctoJobSpecError::DownloadInput);
                }
            } else if !is_layer_path(&input.path) {
                return Err(YoctoJobSpecError::Input);
            }
        }
        Ok(())
    }
}

/// Invalid pinned execution data for a new Yocto job.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum YoctoJobSpecError {
    /// The job has no execution context.
    #[error("missing Yocto execution context")]
    Execution,
    /// The image is not pinned by a lowercase OCI SHA-256 digest.
    #[error("invalid Yocto executor image digest")]
    ExecutorImage,
    /// The target count is outside the execution limit.
    #[error("invalid Yocto target count")]
    Targets,
    /// The literal configuration is larger than the execution limit.
    #[error("Yocto local.conf exceeds the size limit")]
    LocalConf,
    /// The chain is empty or has an invalid domain ID.
    #[error("invalid Yocto trust domain chain")]
    DomainChain,
    /// A pinned snapshot has an invalid ID.
    #[error("invalid Yocto snapshot ID")]
    Snapshot,
    /// A cache reference is outside the chain or not relative to its cache root.
    #[error("invalid Yocto cache input reference")]
    Input,
    /// A download object path is malformed or maps to a repeated mirror path.
    #[error("invalid or duplicate Yocto download input")]
    DownloadInput,
}

/// Pinned execution data. Source shard addresses are resolved at dispatch time.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoExecution {
    /// Yocto release series.
    pub release: YoctoRelease,
    /// OCI manifest digest in `sha256:<64 lowercase hex digits>` form.
    pub executor_image: String,
    /// Digest of the immutable planning context.
    pub context_digest: Sha256,
    /// BitBake source snapshot.
    pub bitbake: YoctoSnapshotRef,
    /// Name override for the bundled oe-core project.
    pub core_project: Option<ProjectName>,
    /// Source snapshots in BitBake layer order.
    pub layers: Vec<YoctoLayerRef>,
    /// BitBake machine identifier.
    pub machine: String,
    /// BitBake distribution identifier.
    pub distro: String,
    /// Literal BitBake configuration; do not log.
    pub local_conf: String,
    /// BitBake targets in execution order.
    pub targets: Vec<String>,
    /// Resolved source commits keyed by BitBake PN.
    pub revisions: BTreeMap<String, CommitSha>,
    /// Trust domains in lookup order, starting at the write domain.
    pub domain_chain: Vec<i64>,
}

impl fmt::Debug for YoctoExecution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoExecution")
            .field("release", &self.release)
            .field("context_digest", &self.context_digest)
            .field(
                "local_conf",
                &format_args!("<redacted {} bytes>", self.local_conf.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Source identity frozen with a job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoSnapshotRef {
    /// Project owning the source snapshot.
    pub project: ProjectName,
    /// Immutable source snapshot ID.
    pub snapshot_id: i64,
    /// Commit resolved for the snapshot.
    pub commit: CommitSha,
}

/// Source identity and mount location of an ordered layer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoLayerRef {
    /// Project owning the source snapshot.
    pub project: ProjectName,
    /// Immutable source snapshot ID.
    pub snapshot_id: i64,
    /// Commit resolved for the snapshot.
    pub commit: CommitSha,
    /// Layer root relative to the snapshot tree.
    pub subdir: Option<LayerPath>,
    /// Fixed mount name under `/obsr/layers`.
    pub mount: String,
}

/// A frozen cache object reference, independent of deployment routing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoInputRef {
    /// Cache trust domain ID.
    pub domain: i64,
    /// Cache object namespace.
    pub kind: YoctoInputKind,
    /// Object path relative to the domain and namespace.
    pub path: String,
    /// Checksum of the referenced bytes.
    pub sha256: Sha256,
}

/// Namespace of a referenced cache object.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YoctoInputKind {
    /// BitBake shared state.
    Sstate,
    /// Prefetched source.
    Download,
    /// Dependency graph or planning object.
    Plan,
    /// Signature attribution data.
    Attribution,
}

/// The scheduling strategy used for the Yocto build job.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YoctoJobMode {
    /// Run all configured targets together.
    Batch,
    /// Run a single root or follow-up unit in a precise wave.
    Precise,
}

/// The condition that made the scheduler select batch mode.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum YoctoModeReason {
    /// Precise execution is disabled.
    PreciseDisabled,
    /// No successful build is available.
    ColdStart,
    /// Too many roots require rebuilding.
    RootsOverThreshold,
    /// Global build configuration changed.
    GlobalConfigChanged,
    /// A precise wave did not converge.
    PreciseNotConverged,
}

/// Worker-reported results for one attempt, before import validation.
///
/// The trusted job lease supplies the attempt and the authorized unit membership.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoBuildOutput {
    /// Numeric report schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Unit results, including successes in a partially failed batch.
    pub units: Vec<YoctoUnitResult>,
    /// Uploaded artifact claims to check before publication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<YoctoBuildArtifact>,
}

/// The result reported for an individual unit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoUnitResult {
    /// OBS build unit name, including its flavor when applicable.
    pub unit: MultibuildName,
    /// Attempt outcome, distinct from the scheduler's visible package state.
    pub status: YoctoUnitStatus,
}

/// An outcome reported by BitBake for a unit in the job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoctoUnitStatus {
    /// The unit completed, including when restored from sstate.
    Succeeded {
        /// Actual unit signature, which can differ from the plan's expected signature.
        actual_signature: Sha256,
    },
    /// The unit failed to build.
    Failed {
        /// Actual unit signature, when BitBake reached signature calculation.
        #[serde(skip_serializing_if = "Option::is_none")]
        actual_signature: Option<Sha256>,
        /// Failure diagnostic.
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<String>,
    },
    /// BitBake could not execute the unit due to a dependency failure.
    Blocked {
        /// Unit that prevented execution.
        dependency: MultibuildName,
    },
}

/// A produced artifact and the build unit claiming ownership.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoBuildArtifact {
    /// Unit that produced the artifact.
    pub unit: MultibuildName,
    /// Path relative to the job's artifact upload root.
    pub path: LayerPath,
    /// Checksum of the uploaded bytes.
    pub sha256: Sha256,
    /// Artifact size in bytes.
    pub size: u64,
}
