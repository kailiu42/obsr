//! Directory listings, commit file lists and source link expansion metadata.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::serde_helpers::{UnknownXmlElement, booltf, without_unknown};
use crate::types::{Md5, MultibuildName, ProjectName, RevSpec, SrcMd5, VRev};

/// A shared listing format for projects, packages, files and architectures.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "directory")]
pub struct Directory {
    /// Directory name, whose meaning depends on the endpoint.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Number of entries, when supplied by the frontend.
    #[serde(rename = "@count", skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// Revision of the selected source tree.
    #[serde(rename = "@rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<DirectoryRevision>,
    /// Check-in counter, including dotted values for expanded sources.
    #[serde(rename = "@vrev", skip_serializing_if = "Option::is_none")]
    pub vrev: Option<VRev>,
    /// Identity of the selected source tree.
    #[serde(rename = "@srcmd5", skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<DirectorySource>,
    /// Legacy link target project, superseded by `linkinfo@project`.
    #[serde(rename = "@tproject", skip_serializing_if = "Option::is_none")]
    pub tproject: Option<ProjectName>,
    /// Legacy link target package, superseded by `linkinfo@package`.
    #[serde(rename = "@tpackage", skip_serializing_if = "Option::is_none")]
    pub tpackage: Option<MultibuildName>,
    /// Legacy link target revision, superseded by `linkinfo@rev`.
    #[serde(rename = "@trev", skip_serializing_if = "Option::is_none")]
    pub trev: Option<RevSpec>,
    /// Legacy link target checksum, superseded by `linkinfo@srcmd5`.
    #[serde(rename = "@tsrcmd5", skip_serializing_if = "Option::is_none")]
    pub tsrcmd5: Option<DirectorySource>,
    /// Legacy unexpanded checksum, superseded by `linkinfo@lsrcmd5`.
    #[serde(rename = "@lsrcmd5", skip_serializing_if = "Option::is_none")]
    pub lsrcmd5: Option<SrcMd5>,
    /// Listing error, such as `missing` when a commit needs uploads.
    #[serde(rename = "@error", skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Legacy expanded checksum, superseded by `linkinfo@xsrcmd5`.
    #[serde(rename = "@xsrcmd5", skip_serializing_if = "Option::is_none")]
    pub xsrcmd5: Option<SrcMd5>,
    /// Listing children in wire order. BSXML emits metadata before entries,
    /// whereas the published XSD puts entries first.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "without_unknown"
    )]
    pub items: Vec<DirectoryItem>,
}

/// Source revision as emitted in a listing, including the synthetic `_pattern` revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryRevision {
    /// A regular numeric revision, digest or revision selector.
    Revision(RevSpec),
    /// The synthetic revision of `_pattern` sources.
    Pattern,
}

impl Serialize for DirectoryRevision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Revision(rev) => rev.serialize(serializer),
            Self::Pattern => serializer.serialize_str("pattern"),
        }
    }
}

impl<'de> Deserialize<'de> for DirectoryRevision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == "pattern" {
            return Ok(Self::Pattern);
        }
        RevSpec::try_from(value)
            .map(Self::Revision)
            .map_err(serde::de::Error::custom)
    }
}

/// Source-tree identity, including the backend's named non-digest trees.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectorySource {
    /// A content hash for a stored source tree.
    Digest(SrcMd5),
    /// The synthetic `_pattern` tree.
    Pattern,
    /// The uncommitted upload tree.
    Upload,
}

impl Serialize for DirectorySource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Digest(digest) => digest.serialize(serializer),
            Self::Pattern => serializer.serialize_str("pattern"),
            Self::Upload => serializer.serialize_str("upload"),
        }
    }
}

impl<'de> Deserialize<'de> for DirectorySource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "pattern" => Ok(Self::Pattern),
            "upload" => Ok(Self::Upload),
            _ => SrcMd5::try_from(value)
                .map(Self::Digest)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// A child of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DirectoryItem {
    /// One listed item.
    Entry(DirectoryEntry),
    /// Source link information.
    LinkInfo(LinkInfo),
    /// Information about the source service's last run.
    ServiceInfo(ServiceInfo),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for DirectoryItem {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A listed project, package, file or architecture.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// Uninterpreted item name; the containing endpoint gives it meaning.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// MD5 checksum of a file entry.
    #[serde(rename = "@md5", skip_serializing_if = "Option::is_none")]
    pub md5: Option<Md5>,
    /// Algorithm-qualified checksum or commit validation marker (`new` or `missing`).
    #[serde(rename = "@hash", skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// File size in bytes.
    #[serde(rename = "@size", skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Last modification time in Unix seconds.
    #[serde(rename = "@mtime", skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
    /// Error reading this entry.
    #[serde(rename = "@error", skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Backend-assigned identifier for this entry.
    #[serde(rename = "@id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Origin of a listed package through a project link or interconnect.
    #[serde(rename = "@originproject", skip_serializing_if = "Option::is_none")]
    pub originproject: Option<ProjectName>,
    /// Original package name for a package listing.
    #[serde(rename = "@originpackage", skip_serializing_if = "Option::is_none")]
    pub originpackage: Option<MultibuildName>,
    /// Availability indicator, preserving the XML Schema boolean spelling.
    #[serde(rename = "@available", skip_serializing_if = "Option::is_none")]
    pub available: Option<DirectoryBoolean>,
    /// Recommendation indicator, preserving the XML Schema boolean spelling.
    #[serde(rename = "@recommended", skip_serializing_if = "Option::is_none")]
    pub recommended: Option<DirectoryBoolean>,
    /// `osc` working-copy marker for an entry not stored locally.
    #[serde(
        rename = "@skipped",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub skipped: Option<bool>,
}

/// Both lexical forms of a directory XSD boolean, preserved on output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectoryBoolean {
    /// Boolean true as `true`.
    True,
    /// Boolean false as `false`.
    False,
    /// Boolean true as `1`.
    #[serde(rename = "1")]
    One,
    /// Boolean false as `0`.
    #[serde(rename = "0")]
    Zero,
}

/// Source target and expansion metadata for a linked package.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinkInfo {
    /// Project to which the source link points.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Package to which the source link points.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Target revision specified in the source link.
    #[serde(rename = "@rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<RevSpec>,
    /// Source identity of the resolved target.
    #[serde(rename = "@srcmd5", skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<DirectorySource>,
    /// Target revision used as the merge base.
    #[serde(rename = "@baserev", skip_serializing_if = "Option::is_none")]
    pub baserev: Option<RevSpec>,
    /// Whether expansion tolerates a missing target package.
    #[serde(
        rename = "@missingok",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub missingok: Option<bool>,
    /// Checksum after link expansion.
    #[serde(rename = "@xsrcmd5", skip_serializing_if = "Option::is_none")]
    pub xsrcmd5: Option<SrcMd5>,
    /// Checksum before link expansion.
    #[serde(rename = "@lsrcmd5", skip_serializing_if = "Option::is_none")]
    pub lsrcmd5: Option<SrcMd5>,
    /// Link expansion error.
    #[serde(rename = "@error", skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Most recent source checksum that could be expanded.
    #[serde(rename = "@lastworking", skip_serializing_if = "Option::is_none")]
    pub lastworking: Option<SrcMd5>,
    /// Packages traversed through project links when requested by the caller.
    #[serde(rename = "linked", default, skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<LinkedPackage>,
}

/// A package reached by following project links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedPackage {
    /// Project reached through the link.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Package reached through the link.
    #[serde(rename = "@package")]
    pub package: MultibuildName,
}

/// Source service outcome and expansion checksums.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// Service state, typically `running`, `failed` or `succeeded`.
    #[serde(rename = "@code", skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Expanded checksum.
    #[serde(rename = "@xsrcmd5", skip_serializing_if = "Option::is_none")]
    pub xsrcmd5: Option<SrcMd5>,
    /// Unexpanded checksum.
    #[serde(rename = "@lsrcmd5", skip_serializing_if = "Option::is_none")]
    pub lsrcmd5: Option<SrcMd5>,
    /// Expanded checksum before service processing.
    #[serde(rename = "@lxsrcmd5", skip_serializing_if = "Option::is_none")]
    pub lxsrcmd5: Option<SrcMd5>,
    /// Error attribute in the published XSD; the backend uses an element instead.
    #[serde(rename = "@error", skip_serializing_if = "Option::is_none")]
    pub error_attribute: Option<String>,
    /// Backend service failure detail, which may contain newlines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
