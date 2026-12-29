//! Package metadata for the source API, scheduler, and osc working copies.

use serde::{Deserialize, Serialize};

use super::project::{FlagScope, FlagSet, GroupRole, PersonRole};
use super::serde_helpers::UnknownXmlElement;
use crate::types::{PackageName, ProjectName};

/// A package `_meta` document, retaining the order of its interleaved fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "package")]
pub struct PackageMeta {
    /// Package name; it can be omitted when the request path names the package.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<PackageName>,
    /// Project name; some backend documents and API requests omit it.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Package metadata in wire order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub children: Vec<PackageChild>,
}

/// An interleaved package child element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PackageChild {
    /// Package title.
    Title(String),
    /// Package description.
    Description(String),
    /// Development location.
    Devel(PackageDevel),
    /// Name expression for the target package on release.
    ReleaseName(String),
    /// A user's role within the package.
    Person(PersonRole),
    /// A group's role within the package.
    Group(GroupRole),
    /// Legacy enable rule stored directly under `package` by BSXML.
    Enable(FlagScope),
    /// Legacy disable rule stored directly under `package` by BSXML.
    Disable(FlagScope),
    /// Metadata lock rules.
    Lock(FlagSet),
    /// Build rules.
    Build(FlagSet),
    /// Publishing rules.
    Publish(FlagSet),
    /// Rules for using built binaries in other builds.
    UseForBuild(FlagSet),
    /// Rules for running build checks.
    Check(FlagSet),
    /// Debug information rules.
    DebugInfo(FlagSet),
    /// Binary download rules.
    BinaryDownload(FlagSet),
    /// Source access rules.
    SourceAccess(FlagSet),
    /// Package access rules, present in BSXML but not `package.rng`.
    Access(FlagSet),
    /// Upstream software homepage.
    Url(String),
    /// Source-control synchronization configuration.
    ScmSync(String),
    /// Tag identifying packages whose build counts are synchronized.
    BcntSyncTag(String),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for PackageChild {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Development location, with optional project and package names on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDevel {
    /// Development project, if explicitly set.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Development package, if explicitly set.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageName>,
}
