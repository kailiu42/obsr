//! Source package link definitions (`_link`).

use serde::{Deserialize, Serialize};

use super::serde_helpers::{UnknownXmlElement, without_unknown};
use crate::types::{FileName, MultibuildName, ProjectName, RevSpec, VRev};

/// A source link to another package, optionally modifying its expanded files.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "link")]
pub struct Link {
    /// Target project; omitted for a link within the current project.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Target package; omitted to use the current package's name.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Target revision.
    #[serde(rename = "@rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<RevSpec>,
    /// Target check-in counter.
    #[serde(rename = "@vrev", skip_serializing_if = "Option::is_none")]
    pub vrev: Option<VRev>,
    /// Policy for combining the target and local check-in counters.
    #[serde(rename = "@cicount", skip_serializing_if = "Option::is_none")]
    pub cicount: Option<CheckInCount>,
    /// Target revision from which the three-way merge starts.
    #[serde(rename = "@baserev", skip_serializing_if = "Option::is_none")]
    pub baserev: Option<RevSpec>,
    /// Permits a deleted target package.
    #[serde(rename = "@missingok", skip_serializing_if = "Option::is_none")]
    pub missingok: Option<MissingOk>,
    /// Patch groups; an explicitly empty group is retained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<LinkPatches>,
}

/// How to compute the expanded package's check-in counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckInCount {
    /// Add the target and local counters.
    Add,
    /// Copy the target counter.
    Copy,
    /// Use the local counter only.
    Local,
}

/// The two true spellings accepted by the backend for `_link@missingok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MissingOk {
    /// `true`, also accepted by the published RNG.
    #[serde(rename = "true")]
    True,
    /// `1`, accepted by `BSVerify::verify_link`.
    #[serde(rename = "1")]
    One,
}

/// A patch group, preserving the order of operations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinkPatches {
    /// Patches applied during link expansion.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "without_unknown"
    )]
    pub operations: Vec<LinkPatch>,
}

/// A change made while expanding a source link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LinkPatch {
    /// Add a file checked into the unexpanded package.
    Add(AddPatch),
    /// Apply a local patch by name.
    Apply(NamedPatch),
    /// Drop a target file by name.
    Delete(NamedPatch),
    /// Use a full branch and three-way merge.
    Branch,
    /// Add text to the beginning of the spec file.
    #[serde(rename = "topadd")]
    TopAdd(String),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for LinkPatch {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Parameters of an `<add>` patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddPatch {
    /// File to add.
    #[serde(rename = "@name")]
    pub name: FileName,
    /// Patch or archive type.
    #[serde(rename = "@type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Insertion point supplied to the patch processor.
    #[serde(rename = "@after", skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Patch options.
    #[serde(rename = "@popt", skip_serializing_if = "Option::is_none")]
    pub popt: Option<String>,
    /// Target directory.
    #[serde(rename = "@dir", skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
}

/// Parameters of `<apply>` and `<delete>` patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedPatch {
    /// File to apply or delete.
    #[serde(rename = "@name")]
    pub name: FileName,
}
