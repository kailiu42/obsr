//! Public `_buildinfo` responses and internal scheduler-to-worker build jobs.

use serde::{Deserialize, Serialize};

use crate::types::{
    Arch, FileName, Md5, MultibuildName, PackageCode, ProjectName, RepoName, RevSpec, SrcMd5,
};

use super::{XmlError, serde_helpers::bool01};

impl BuildInfo {
    /// Decodes a stored job's single `<buildinfo>` document.
    ///
    /// Unfamiliar fields are ignored for compatibility with older schedulers.
    ///
    /// # Errors
    ///
    /// Returns an error on a wrong root, invalid buildinfo, or trailing content.
    pub fn from_job_xml(input: &str) -> Result<Self, XmlError> {
        use quick_xml::{Reader, events::Event};

        // The generic DTO deserializer accepts other root names and can buffer
        // trailing text. Check the document boundary with the event reader.
        let mut reader = Reader::from_str(input);
        let mut seen_root = false;
        loop {
            match reader.read_event()? {
                Event::Start(tag) if !seen_root && tag.name().as_ref() == "buildinfo" => {
                    reader.read_to_end(tag.name())?;
                    seen_root = true;
                }
                Event::Empty(tag) if !seen_root && tag.name().as_ref() == "buildinfo" => {
                    seen_root = true;
                }
                Event::Decl(_) if !seen_root => {}
                Event::Comment(_) | Event::PI(_) => {}
                Event::Text(text)
                    if text
                        .bytes()
                        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) => {}
                Event::Eof if seen_root => return super::from_str(input),
                _ => {
                    return Err(XmlError::Unsupported {
                        path: "/buildinfo".into(),
                    });
                }
            }
        }
    }
}

/// Build inputs in the order defined by the backend's `BSXML::$buildinfo`.
///
/// Public responses and scheduled jobs populate different subsets. The upstream
/// finished-job fixture also uses the legacy attributes and child elements
/// described below; these are kept separate from their modern equivalents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "buildinfo")]
#[non_exhaustive]
pub struct BuildInfo {
    /// Project owning the build.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Target repository.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Source package, with its flavor if this is a multibuild job.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Internal release name used for a maintenance incident.
    #[serde(rename = "@releasename", skip_serializing_if = "Option::is_none")]
    pub releasename: Option<String>,
    /// Source server address given to the worker.
    #[serde(rename = "@srcserver", skip_serializing_if = "Option::is_none")]
    pub srcserver: Option<String>,
    /// Repository server address given to the worker.
    #[serde(rename = "@reposerver", skip_serializing_if = "Option::is_none")]
    pub reposerver: Option<String>,
    /// Public repository download base URL.
    #[serde(rename = "@downloadurl", skip_serializing_if = "Option::is_none")]
    pub downloadurl: Option<String>,
    /// Architecture attribute in the legacy job layout.
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub legacy_arch: Option<Arch>,
    /// Ready timestamp attribute in the legacy job layout.
    #[serde(rename = "@readytime", skip_serializing_if = "Option::is_none")]
    pub legacy_readytime: Option<u64>,
    /// Status code attribute in the legacy job layout.
    #[serde(rename = "@code", skip_serializing_if = "Option::is_none")]
    pub legacy_code: Option<PackageCode>,
    /// Project child element in the legacy job layout.
    #[serde(rename = "project", skip_serializing_if = "Option::is_none")]
    pub legacy_project: Option<ProjectName>,
    /// Package child element in the legacy job layout.
    #[serde(rename = "package", skip_serializing_if = "Option::is_none")]
    pub legacy_package: Option<MultibuildName>,
    /// Backend job name, distinct from a database job ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// Target architecture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Host architecture for a cross build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostarch: Option<Arch>,
    /// Cross-build architecture selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crossarch: Option<Arch>,
    /// Build input calculation error, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Source revision checksum or Git object ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<SrcMd5>,
    /// Checksum or Git object ID used to verify the retrieved sources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifymd5: Option<SrcMd5>,
    /// Source revision on which the build operates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<RevSpec>,
    /// SCM sync descriptor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcs: Option<String>,
    /// OBS distribution URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disturl: Option<String>,
    /// Human-readable build trigger explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Number of builds blocked on this job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed: Option<u64>,
    /// Time of the last relevant source commit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revtime: Option<u64>,
    /// Time when the job became ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readytime: Option<u64>,
    /// Timestamp supplied to a reproducible build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buildtime: Option<u64>,
    /// Obsolete spelling of the build recipe name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub specfile: Option<String>,
    /// Recipe name; a legacy job may contain a present but empty `<file/>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Repository child element in the legacy job layout, which can be empty.
    #[serde(rename = "repository", skip_serializing_if = "Option::is_none")]
    pub legacy_repository: Option<String>,
    /// Combined package version and release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub versrel: Option<String>,
    /// Build counter within the source version and release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bcnt: Option<u64>,
    /// Release supplied to the package build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Build configuration text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
    /// Whether to build debug info packages.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub debuginfo: Option<bool>,
    /// Whether to run build checks. An omitted value leaves checks enabled.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub check: Option<bool>,
    /// Requested compiler-cache implementation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ccache: Option<String>,
    /// Package constraints file checksum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraintsmd5: Option<Md5>,
    /// Constraint directives from project configuration.
    #[serde(
        rename = "prjconfconstraint",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub project_constraints: Vec<String>,
    /// Constraint directives supplied by the recipe.
    #[serde(rename = "constraint", default, skip_serializing_if = "Vec::is_empty")]
    pub recipe_constraints: Vec<String>,
    /// Binary package names produced from the recipe.
    #[serde(rename = "subpack", default, skip_serializing_if = "Vec::is_empty")]
    pub subpackages: Vec<String>,
    /// KIWI image types.
    #[serde(rename = "imagetype", default, skip_serializing_if = "Vec::is_empty")]
    pub image_types: Vec<String>,
    /// Whether to omit debug packages from the image.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub nodbgpkgs: Option<bool>,
    /// Whether to omit source packages from the image.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub nosrcpkgs: Option<bool>,
    /// Metadata generation algorithm selected for the worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genmetaalgo: Option<String>,
    /// Whether to generate build metadata using binary IDs.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub forcebinaryidmeta: Option<bool>,
    /// Build-log inactivity limit in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logidlelimit: Option<u64>,
    /// Build-log size limit in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logsizelimit: Option<u64>,
    /// Checksum of the dynamically generated build requirements.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genbuildreqs: Option<Md5>,
    /// Whether to withhold the build result as an input to other builds.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub nouseforbuild: Option<bool>,
    /// Repository used for the OBS-generated diff.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obsgendiff: Option<GeneratedDiffTarget>,
    /// Dependency expressions from the recipe.
    #[serde(rename = "dep", default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    /// Ordered resolved build inputs.
    #[serde(rename = "bdep", default, skip_serializing_if = "Vec::is_empty")]
    pub build_dependencies: Vec<BuildDependency>,
    /// Obsolete preinstall dependency list.
    #[serde(rename = "pdep", default, skip_serializing_if = "Vec::is_empty")]
    pub preinstall_dependencies: Vec<String>,
    /// Repository lookup path for the build target.
    #[serde(rename = "path", default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<BuildPath>,
    /// Repository lookup path for host-system inputs.
    #[serde(rename = "syspath", default, skip_serializing_if = "Vec::is_empty")]
    pub system_paths: Vec<BuildPath>,
    /// Repository lookup path for container inputs.
    #[serde(
        rename = "containerpath",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub container_paths: Vec<BuildPath>,
    /// Embedded container annotation document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containerannotation: Option<String>,
    /// Build dependency expander trace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expanddebug: Option<String>,
    /// Recipe name for the next stage of a build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub followupfile: Option<FileName>,
    /// Stage count used to prevent follow-up loops.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub followupsteps: Option<u64>,
    /// Job checksum assigned by the master dispatcher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masterdispatched: Option<Md5>,
    /// Whether to bypass detection of unchanged builds.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub nounchanged: Option<bool>,
    /// Build modules to enable.
    #[serde(rename = "module", default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
    /// Package supplying modularity metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_package: Option<MultibuildName>,
    /// Source checksum of the modularity package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_srcmd5: Option<SrcMd5>,
    /// RPM macro text for the module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_macros: Option<String>,
    /// Modularity label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_label: Option<String>,
    /// Modularity platform.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_platform: Option<String>,
    /// Modularity metadata supplied to the worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_meta: Option<String>,
    /// Module metadata YAML exposed by the public buildinfo endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modularity_yaml: Option<String>,
    /// Whether to generate SLSA provenance.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bool01")]
    pub slsaprovenance: Option<bool>,
    /// Download URL for SLSA materials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slsadownloadurl: Option<String>,
    /// Builder URI recorded in SLSA provenance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slsabuilder: Option<String>,
    /// Signing flavor selected for the job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signflavor: Option<String>,
    /// Repository used for the reproducibility job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reprorepoid: Option<RepoName>,
    /// Checksum identifying the reproducibility job input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reprojobid: Option<SrcMd5>,
    /// Preinstall image matching the resolved build dependencies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preinstallimage: Option<PreinstallImage>,
}

/// Project and repository from which the worker retrieves OBS-generated diffs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GeneratedDiffTarget {
    /// Release target project.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Release target repository.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
}

/// A resolved build dependency, including install flags and source location.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BuildDependency {
    /// Binary dependency name or extra source file name.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Install before processing the regular dependency set.
    #[serde(
        rename = "@preinstall",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub preinstall: Option<bool>,
    /// Include in the virtual machine setup.
    #[serde(
        rename = "@vminstall",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub vminstall: Option<bool>,
    /// Preinstall into the cross-build environment.
    #[serde(
        rename = "@cbpreinstall",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub cbpreinstall: Option<bool>,
    /// Install into the cross-build environment.
    #[serde(
        rename = "@cbinstall",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub cbinstall: Option<bool>,
    /// Run the package's install scripts.
    #[serde(
        rename = "@runscripts",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub runscripts: Option<bool>,
    /// Omit the dependency from build metadata.
    #[serde(
        rename = "@notmeta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub notmeta: Option<bool>,
    /// Do not install the dependency.
    #[serde(
        rename = "@noinstall",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub noinstall: Option<bool>,
    /// Install only for the build system, not the target.
    #[serde(
        rename = "@installonly",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub installonly: Option<bool>,
    /// Install into the target sysroot.
    #[serde(
        rename = "@sysroot",
        default,
        skip_serializing_if = "Option::is_none",
        with = "bool01"
    )]
    pub sysroot: Option<bool>,
    /// Package format's version epoch.
    #[serde(rename = "@epoch", skip_serializing_if = "Option::is_none")]
    pub epoch: Option<String>,
    /// Binary version; extra source inputs use an empty version.
    #[serde(rename = "@version", skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Binary release.
    #[serde(rename = "@release", skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Binary architecture.
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Binary header checksum.
    #[serde(rename = "@hdrmd5", skip_serializing_if = "Option::is_none")]
    pub hdrmd5: Option<Md5>,
    /// Project providing the input.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Repository providing the input.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Repository architecture or `src` for an extra source input.
    #[serde(rename = "@repoarch", skip_serializing_if = "Option::is_none")]
    pub repoarch: Option<Arch>,
    /// Binary file name, when distinct from the dependency name.
    #[serde(rename = "@binary", skip_serializing_if = "Option::is_none")]
    pub binary: Option<FileName>,
    /// Source package providing the input, possibly flavored.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Source checksum for an extra source input.
    #[serde(rename = "@srcmd5", skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<SrcMd5>,
    /// Embedded annotation for a container input.
    #[serde(rename = "@annotation", skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
}

/// A repository lookup entry in `path`, `syspath`, or `containerpath`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BuildPath {
    /// Project descriptor, which may be the special `_obsrepositories` entry.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Repository descriptor, which may be empty for `_obsrepositories`.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// Internal server from which the worker should retrieve inputs.
    #[serde(rename = "@server", skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Public download URL for this repository.
    #[serde(rename = "@url", skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Cached image and the binaries it already contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PreinstallImage {
    /// Project supplying the image.
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectName>,
    /// Repository supplying the image.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Repository architecture supplying the image.
    #[serde(rename = "@repoarch", skip_serializing_if = "Option::is_none")]
    pub repoarch: Option<Arch>,
    /// Package producing the image.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Image file name.
    #[serde(rename = "@filename", skip_serializing_if = "Option::is_none")]
    pub filename: Option<FileName>,
    /// Checksum identifying the preinstall image.
    #[serde(rename = "@hdrmd5", skip_serializing_if = "Option::is_none")]
    pub hdrmd5: Option<Md5>,
    /// Names of binaries present in the image.
    #[serde(rename = "binary", default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<String>,
    /// External download URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}
