//! Runner output for the resolve, plan, and fetch phases.
//!
//! These reports are untrusted. Consumers check size limits, graph integrity, and
//! source membership against the claimed task's immutable context. The task lease
//! and trusted fetch metadata determine the trust domain and source privacy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{LayerPath, YoctoPackageKind, YoctoSchemaVersion};
use crate::scm::CommitSha;
use crate::types::{MultibuildName, ProjectName, Sha256};

/// Resolved `AUTOREV` inputs to freeze into the next build context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoResolveOutput {
    /// Numeric report schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Resolved commit for each affected BitBake `PN`.
    pub revisions: BTreeMap<String, CommitSha>,
}

/// Planner report stored in `plan.json.zst` after validation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoPlanOutput {
    /// Numeric report schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Units in the configured target closure.
    pub units: Vec<YoctoPlanUnit>,
    /// Configured targets that did not resolve to a build unit, keyed by target.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_targets: BTreeMap<String, YoctoSkipReason>,
}

/// One recipe, image, or SDK unit in the plan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoPlanUnit {
    /// OBS build unit name, including its flavor when applicable.
    pub unit: MultibuildName,
    /// Original BitBake `PN`.
    pub pn: String,
    /// Kind determined by BitBake.
    pub kind: YoctoPackageKind,
    /// Source layer project in the context.
    pub layer: ProjectName,
    /// Path of the selected recipe relative to its source tree.
    pub recipe_path: LayerPath,
    /// Applied appends, in BitBake application order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub appends: Vec<YoctoAppend>,
    /// Digest of the sorted task names and unihashes in the target closure.
    pub signature: Sha256,
    /// Direct unit dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<MultibuildName>,
    /// Task names for which sstate is missing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_sstate: Vec<String>,
    /// Downloads required by this unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub downloads: Vec<YoctoDownloadRequirement>,
    /// BitBake's reason for not planning execution of this unit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<YoctoSkipReason>,
    /// Attribution of a signature change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<YoctoCause>,
}

/// An applied `.bbappend` and the layer whose source tree contains it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoAppend {
    /// Layer project in the context.
    pub layer: ProjectName,
    /// Append file path relative to its source tree.
    pub path: LayerPath,
}

/// A download requested by the planner, not a grant to access its origin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoDownloadRequirement {
    /// Download path in the local mirror, including nested uninative archives.
    pub filename: LayerPath,
    /// Untrusted source URI. Strip credentials and query data before logging it.
    pub source_uri: String,
    /// Expected checksum when available during planning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256>,
    /// Fixed revisions that a full SCM mirror must contain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<YoctoSourceRevision>,
}

/// A resolved revision and, when required by BitBake, its branch constraint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoSourceRevision {
    /// Native SCM revision identifier.
    pub revision: String,
    /// Branch that must contain this revision; absent for Git `nobranch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Why a target or unit could not be planned.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoctoSkipReason {
    /// BitBake evaluated the recipe but excluded it.
    Excluded {
        /// BitBake diagnostic.
        details: String,
    },
    /// No recipe can provide a requirement.
    MissingProvider {
        /// Provider requested by the recipe or target.
        provider: String,
    },
    /// The requested target does not exist.
    MissingTarget,
}

/// Attribution of a planned unit's signature change.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoCause {
    /// The immediate changes affecting the unit.
    pub direct: Vec<YoctoDirectCause>,
    /// Unit that introduced the change, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_unit: Option<MultibuildName>,
    /// Original input revision responsible for the change, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<YoctoChangeOrigin>,
}

/// An immediate input or dependency change reported by BitBake.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoctoDirectCause {
    /// A BitBake variable changed.
    Variable {
        /// Name of the changed variable.
        name: String,
    },
    /// A file in a layer changed.
    File {
        /// Layer project containing the changed file.
        layer: ProjectName,
        /// Changed file relative to the layer's source tree.
        path: LayerPath,
    },
    /// A dependency changed.
    Dependency {
        /// Unit whose change propagated to this unit.
        unit: MultibuildName,
    },
}

/// The revised source input that introduced a signature change.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoctoChangeOrigin {
    /// A changed layer snapshot.
    LayerCommit {
        /// Layer project containing the new commit.
        layer: ProjectName,
        /// New layer revision.
        commit: CommitSha,
    },
    /// A changed fixed `AUTOREV` revision.
    Autorev {
        /// Original BitBake `PN` whose revision was resolved.
        pn: String,
        /// Newly resolved revision.
        revision: CommitSha,
    },
}

/// Download report from an isolated fetch task.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoFetchOutput {
    /// Numeric report schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Downloads produced by the task.
    pub downloads: Vec<YoctoFetchedDownload>,
    /// Fetch failures by BitBake PN; an empty key denotes uninative.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failures: BTreeMap<String, String>,
}

/// An uploaded download to verify against trusted storage and proxy metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoctoFetchedDownload {
    /// Download path in the local mirror, including nested uninative archives.
    pub filename: LayerPath,
    /// Checksum of the downloaded bytes.
    pub sha256: Sha256,
    /// Download size in bytes.
    pub size: u64,
    /// Claimed source URI, not proof of origin or source visibility. Do not log it raw.
    pub source_uri: String,
}
