//! Rebuild reasons and the metadata decision table.

use obsr_model::types::RebuildMode;
use serde::Serialize;

/// Retry grace period for a setup failure or exhausted job.
const RETRY_AFTER_SECONDS: i64 = 4 * 60 * 60;

/// The result of evaluating stored metadata against the current source and dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaComparison<'a> {
    /// There is no prior build metadata.
    Missing,
    /// The source checksum in the first metadata line is no longer current.
    SourceChanged,
    /// The source is unchanged, but the metadata records a build setup failure.
    Fake {
        /// Time the failure metadata was recorded, in Unix seconds.
        updated_at: i64,
    },
    /// The source and relevant dependencies are unchanged.
    Unchanged,
    /// The source matches but dependency metadata differs for the configured rebuild mode.
    Changed {
        /// First difference depth in the full (unfiltered) metadata.
        depth: usize,
        /// Changes at the repository's configured rebuild depth.
        packagechange: &'a [PackageChange],
    },
}

/// A binary dependency change attached to a metadata-triggered build reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageChange {
    /// Operation observed when comparing the old and new metadata.
    pub change: ChangeKind,
    /// Binary key, including the dependency path for transitive changes.
    pub key: String,
}

/// Operations reported by the repository's metadata diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// An existing dependency's checksum changed.
    Md5sum,
    /// A dependency was added.
    Added,
    /// A dependency was removed.
    Removed,
}

/// A reason to schedule a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildReason {
    /// No prior build metadata exists.
    NewBuild,
    /// The source checksum changed.
    SourceChange,
    /// Dependency metadata changed.
    MetaChange,
    /// The grace period for a transient build failure elapsed.
    RetryingBadBuild,
}

impl RebuildReason {
    /// The OBS reason text persisted with the job.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewBuild => "new build",
            Self::SourceChange => "source change",
            Self::MetaChange => "meta change",
            Self::RetryingBadBuild => "retrying bad build",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rebuild {
    Done,
    Failed,
    Build(RebuildReason),
}

impl MetaComparison<'_> {
    /// Whether `rebuild=local` can reuse matching, non-fake metadata despite blocked inputs.
    pub(super) fn reusable_for_local(self) -> bool {
        matches!(self, Self::Unchanged | Self::Changed { .. })
    }
}

/// Whether a setup failure or exhausted job is old enough to retry.
#[must_use]
pub fn retry_due(now: i64, updated_at: i64) -> bool {
    now.saturating_sub(updated_at) >= RETRY_AFTER_SECONDS
}

pub(super) fn decide(
    mode: RebuildMode,
    meta: MetaComparison<'_>,
    now: i64,
    exhausted_at: Option<i64>,
) -> Rebuild {
    if exhausted_at.is_some_and(|at| !retry_due(now, at)) {
        return Rebuild::Failed;
    }

    // BSSched/BuildJob/Package.pm: compare source before evaluating fake metadata.
    match meta {
        MetaComparison::Missing => Rebuild::Build(RebuildReason::NewBuild),
        MetaComparison::SourceChanged => Rebuild::Build(RebuildReason::SourceChange),
        MetaComparison::Fake { updated_at } if !retry_due(now, updated_at) => Rebuild::Failed,
        MetaComparison::Fake { .. } => Rebuild::Build(RebuildReason::RetryingBadBuild),
        MetaComparison::Changed { .. } if mode != RebuildMode::Local => {
            Rebuild::Build(RebuildReason::MetaChange)
        }
        MetaComparison::Changed { .. } | MetaComparison::Unchanged => match exhausted_at {
            Some(_) => Rebuild::Build(RebuildReason::RetryingBadBuild),
            None => Rebuild::Done,
        },
    }
}

#[cfg(kani)]
mod verification;
