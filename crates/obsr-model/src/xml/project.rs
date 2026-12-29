//! Project metadata for the source API and the scheduler.

use serde::{Deserialize, Serialize};

use super::serde_helpers::UnknownXmlElement;
use crate::types::{
    Arch, BlockMode, GroupTitle, LinkedBuildMode, LocalRole, Login, ProjectKind, ProjectName,
    RebuildMode, RepoName,
};

/// A project's `_meta` document, including fields emitted only by the source server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "project")]
pub struct ProjectMeta {
    /// Project name; it can be omitted in an API request scoped to a project.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<ProjectName>,
    /// Project kind; absence leaves the server's default in effect.
    #[serde(rename = "@kind", skip_serializing_if = "Option::is_none")]
    pub kind: Option<ProjectKind>,
    /// Project title, required by the API schema but optional in BSXML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Project description, required by the API schema but optional in BSXML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Interleaved project metadata in wire order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub children: Vec<ProjectChild>,
}

/// An element following the project title and description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ProjectChild {
    /// Project homepage.
    Url(String),
    /// Source inheritance from another project.
    Link(ProjectLink),
    /// The local interconnect mount for this remotely hosted project.
    MountProject(ProjectName),
    /// URL of the remotely hosted build service.
    RemoteUrl(String),
    /// Project name on the remote build service, emitted by BSXML and Rails.
    RemoteProject(ProjectName),
    /// Source-control synchronization configuration.
    ScmSync(String),
    /// Build configuration included by the backend's `withconfig` option.
    Config(String),
    /// Development project.
    Devel(ProjectDevel),
    /// A user's role within the project.
    Person(PersonRole),
    /// A group's role within the project.
    Group(GroupRole),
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
    /// Project access rules.
    Access(FlagSet),
    /// Projects maintained by this maintenance project.
    Maintenance(Maintenance),
    /// A build repository.
    Repository(Repository),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for ProjectChild {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A project-level link and its optional revision extension policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLink {
    /// Project supplying inherited sources.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Revision-extension policy; absence leaves the default in effect.
    #[serde(rename = "@vrevmode", skip_serializing_if = "Option::is_none")]
    pub vrev_mode: Option<VRevMode>,
}

/// How a project link changes the inherited version revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VRevMode {
    /// Remove the revision extension.
    Unextend,
    /// Extend the revision.
    Extend,
}

/// The development location named in project metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDevel {
    /// Development project name.
    #[serde(rename = "@project")]
    pub project: ProjectName,
}

/// A local role granted to a user in project or package metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonRole {
    /// Login of the user receiving the role.
    #[serde(rename = "@userid")]
    pub user_id: Login,
    /// Role within the project or package.
    #[serde(rename = "@role")]
    pub role: LocalRole,
}

/// A local role granted to a group in project or package metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRole {
    /// Title of the group receiving the role.
    #[serde(rename = "@groupid")]
    pub group_id: GroupTitle,
    /// Role within the project or package.
    #[serde(rename = "@role")]
    pub role: LocalRole,
}

/// Rules for one flag kind, in the order in which they appear on the wire.
///
/// A present empty set is distinct from an omitted flag element. The API schema
/// limits the rules for simple flags; the backend uses this shape for every kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSet {
    /// Enable and disable rules in their original order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub rules: Vec<FlagRule>,
}

/// One ordered rule inside a project or package flag element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FlagRule {
    /// Enable the flag within the given scope.
    Enable(FlagScope),
    /// Disable the flag within the given scope.
    Disable(FlagScope),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for FlagRule {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Selectors on an enable or disable rule; an absent selector applies to all values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagScope {
    /// Restrict the rule to this architecture.
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Restrict the rule to this repository.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
}

/// The list of projects maintained by a maintenance project.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Maintenance {
    /// Maintained project references.
    #[serde(rename = "maintains", default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<MaintainedProject>,
}

/// A reference to a maintained project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainedProject {
    /// Name of the maintained project.
    #[serde(rename = "@project")]
    pub project: ProjectName,
}

/// A project repository, including Download on Demand (DoD) and expanded metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repository {
    /// Repository name within its parent project.
    #[serde(rename = "@name")]
    pub name: RepoName,
    /// How broadly a source change triggers dependent rebuilds.
    #[serde(rename = "@rebuild", skip_serializing_if = "Option::is_none")]
    pub rebuild: Option<RebuildMode>,
    /// Which unfinished dependencies block builds.
    #[serde(rename = "@block", skip_serializing_if = "Option::is_none")]
    pub block: Option<BlockMode>,
    /// Which packages inherited through project links are built here.
    #[serde(rename = "@linkedbuild", skip_serializing_if = "Option::is_none")]
    pub linked_build: Option<LinkedBuildMode>,
    /// Repository metadata in wire order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub children: Vec<RepositoryChild>,
}

/// An interleaved repository child element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RepositoryChild {
    /// External binary repository used for DoD.
    Download(DownloadRepository),
    /// Where binaries from this repository are released.
    ReleaseTarget(ReleaseTarget),
    /// Host repository for a cross build.
    HostSystem(RepositoryRef),
    /// Repository used to resolve build dependencies.
    Path(RepositoryRef),
    /// Original repository of an expanded repository (BSXML only).
    Base(RepositoryRef),
    /// Architecture built by this repository.
    Arch(Arch),
    /// Backend repository status, such as `disabled` (BSXML only).
    Status(String),
    /// Native host architecture for a cross build (BSXML only).
    CrossHostArch(Arch),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for RepositoryChild {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A repository reference used by path, host system, and expanded base entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryRef {
    /// Project containing the repository.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Referenced repository name.
    #[serde(rename = "@repository")]
    pub repository: RepoName,
}

/// A repository that receives binaries on release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTarget {
    /// Project containing the destination repository.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Destination repository name.
    #[serde(rename = "@repository")]
    pub repository: RepoName,
    /// What action can trigger the release; absence means no release action.
    #[serde(rename = "@trigger", skip_serializing_if = "Option::is_none")]
    pub trigger: Option<ReleaseTrigger>,
}

/// The action associated with a release target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseTrigger {
    /// Release on a manual command.
    Manual,
    /// Release on a maintenance event.
    Maintenance,
    /// Use the target to generate an OBS release diff.
    ObsGenDiff,
}

/// A Download on Demand source for one scheduler architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRepository {
    /// Scheduler architecture that uses the source.
    #[serde(rename = "@arch")]
    pub arch: Arch,
    /// External package repository URL.
    #[serde(rename = "@url")]
    pub url: String,
    /// Format of the external repository's metadata.
    #[serde(rename = "@repotype")]
    pub repo_type: DownloadRepoType,
    /// Metadata filters and verification material in wire order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub children: Vec<DownloadChild>,
}

/// Supported metadata formats of an external DoD repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DownloadRepoType {
    /// RPM-MD.
    RpmMd,
    /// SUSE tags.
    SuseTags,
    /// Debian.
    Deb,
    /// Arch Linux.
    Arch,
    /// Mandriva.
    Mdk,
    /// Container image registry.
    Registry,
    /// Alpine APK.
    Apk,
}

/// An interleaved Download on Demand child element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DownloadChild {
    /// Comma-separated binary architecture filter.
    ArchFilter(String),
    /// Trusted host used to verify repository metadata.
    Master(DownloadMaster),
    /// OpenPGP public key material used to verify metadata signatures.
    PubKey(String),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for DownloadChild {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Optional master host and TLS certificate fingerprint for DoD.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadMaster {
    /// Master URL, required by the API schema but optional in BSXML.
    #[serde(rename = "@url", skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// TLS certificate fingerprint rather than a CA trust configuration.
    #[serde(rename = "@sslfingerprint", skip_serializing_if = "Option::is_none")]
    pub ssl_fingerprint: Option<String>,
}
