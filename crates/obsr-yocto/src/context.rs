//! Immutable inputs to Yocto resolve, plan, and build work.
//!
//! The planner stages the recorded BitBake `subdir` as its tool root and uses
//! the frozen layer mount tokens unchanged. Its exact plan lease publishes
//! native BitBake target bindings in `Completion::Planned.stats.target_overrides`
//! (configured target to unit name). When comparing against previous sigdata,
//! include the prior plan's `previous_context_id` in the same stats object;
//! it is evidence about the receipt, not an input to the canonical digest.

use std::{collections::BTreeMap, fmt};

use obsr_model::{
    scm::CommitSha,
    types::{ProjectName, Sha256},
    yocto::{LayerPath, YoctoRelease, YoctoSchemaVersion},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256 as Sha256Digest};

use crate::digest::{DigestWriter, lower_hex};

/// A trusted source snapshot of a tool or bundled core repository.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BitbakeInput {
    /// Project owning the snapshot.
    pub project: ProjectName,
    /// Immutable source snapshot ID.
    pub snapshot_id: i64,
    /// Git commit of the snapshot.
    pub commit: CommitSha,
    /// Source root relative to the snapshot; `None` uses the snapshot root.
    pub subdir: Option<LayerPath>,
}

/// A layer added to the executor's bundled layers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LayerInput {
    /// Project owning the snapshot.
    pub project: ProjectName,
    /// Immutable source snapshot ID.
    pub snapshot_id: i64,
    /// Git commit of the snapshot.
    pub commit: CommitSha,
    /// Layer root relative to the snapshot; `None` uses the snapshot root.
    pub subdir: Option<LayerPath>,
    /// Fixed token under `/obsr/layers`, derived by [`layer_mount`].
    pub mount: String,
}

/// Versioned scheduling inputs, excluding credentials and transfer locations.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextInputs {
    /// Digest and storage schema version.
    pub schema_version: YoctoSchemaVersion,
    /// Write domain of the composition.
    pub domain_id: i64,
    /// Yocto release series.
    pub release: YoctoRelease,
    /// Pinned OCI manifest digest in `sha256:<64 lowercase hex digits>` form.
    pub executor_image: String,
    /// Source snapshot providing the BitBake tool.
    pub bitbake: BitbakeInput,
    /// Name override for the executor image's bundled oe-core project.
    pub core_project: Option<ProjectName>,
    /// Trusted source identity for oe-core in the pinned image.
    pub core_snapshot: BitbakeInput,
    /// Ordered layer snapshots; changing layer order changes the context.
    pub layers: Vec<LayerInput>,
    /// BitBake machine identifier.
    pub machine: String,
    /// BitBake distro identifier.
    pub distro: String,
    /// Literal BitBake configuration text; do not log it.
    pub local_conf: String,
    /// BitBake targets in configured execution order.
    pub targets: Vec<String>,
    /// Resolved source commits keyed by BitBake `PN`.
    pub revisions: BTreeMap<String, CommitSha>,
    /// Immutable composition configuration revision.
    pub config_rev: i64,
}

impl fmt::Debug for ContextInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextInputs")
            .field("schema_version", &self.schema_version)
            .field("release", &self.release)
            .finish_non_exhaustive()
    }
}

impl ContextInputs {
    /// Hashes compact UTF-8 JSON in schema field order, with revision keys
    /// sorted lexicographically. Layer and target order and the literal
    /// configuration text are preserved.
    ///
    /// # Errors
    ///
    /// Returns any JSON serialization error.
    pub fn digest(&self) -> Result<Sha256, serde_json::Error> {
        let mut writer = DigestWriter::default();
        serde_json::to_writer(&mut writer, self)?;
        Ok(writer.finish())
    }
}

/// Returns a stable, filesystem-safe mount token for the exact project name.
///
/// The full lowercase SHA-256 hex digest fits the runner's identifier limit
/// regardless of the project name's length or namespace depth.
#[must_use]
pub fn layer_mount(project: &ProjectName) -> String {
    lower_hex(&Sha256Digest::digest(project.as_str().as_bytes()))
}

#[cfg(test)]
mod tests;
