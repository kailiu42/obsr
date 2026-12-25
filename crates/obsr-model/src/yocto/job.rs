//! Stored Yocto job specifications and untrusted build result reports.

use serde::{Deserialize, Serialize};

use super::{LayerPath, YoctoSchemaVersion};
use crate::types::{MultibuildName, Sha256};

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
