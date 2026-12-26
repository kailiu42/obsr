//! Yocto composition configuration and versioned planning and build contracts.

mod download;
mod job;
mod plan;

use std::collections::BTreeMap;
use std::fmt::{self, Display};
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_saphyr::MergeKeyPolicy;
use serde_saphyr::granit_parser::{Event, Parser};
use thiserror::Error;

use crate::scm::CommitSha;
use crate::types::{ProjectName, RepoName};

pub use self::download::{
    DownloadObjectError, PlannedDownload, SCM_MIRROR_PREFIX, download_mirror_path,
    download_object_path_is_valid, is_scm_mirror_name,
};
pub use self::job::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoExecution, YoctoInputKind, YoctoInputRef,
    YoctoJobMode, YoctoJobSpec, YoctoJobSpecError, YoctoLayerRef, YoctoModeReason,
    YoctoSnapshotRef, YoctoUnitResult, YoctoUnitStatus,
};
pub use self::plan::{
    YoctoAppend, YoctoCause, YoctoChangeOrigin, YoctoDirectCause, YoctoDownloadRequirement,
    YoctoFetchOutput, YoctoFetchedDownload, YoctoPlanOutput, YoctoPlanUnit, YoctoResolveOutput,
    YoctoSkipReason, YoctoSourceRevision,
};

const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
const MAX_CONF_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 8;
const MAX_TARGETS: usize = 256;
const MAX_REPOSITORIES: usize = 64;
const MAX_PINS: usize = 256;

/// Numeric schema version for Yocto planning and build documents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum YoctoSchemaVersion {
    /// The initial JSON contract.
    V1,
}

impl TryFrom<u32> for YoctoSchemaVersion {
    type Error = &'static str;

    fn try_from(version: u32) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::V1),
            _ => Err("unsupported Yocto schema version"),
        }
    }
}

impl From<YoctoSchemaVersion> for u32 {
    fn from(version: YoctoSchemaVersion) -> Self {
        match version {
            YoctoSchemaVersion::V1 => 1,
        }
    }
}

/// Invalid Yocto role or package kind.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum YoctoKindError {
    /// The project role is unknown.
    #[error("invalid Yocto project role")]
    Role,
    /// The package kind is unknown.
    #[error("invalid Yocto package kind")]
    Package,
}

macro_rules! string_enum {
    (
        $(#[$type_attr:meta])* $name:ident, $error_type:ty, $error:expr;
        $($(#[$attr:meta])* $variant:ident = $value:literal),+ $(,)?
    ) => {
        $(#[$type_attr])*
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
        pub enum $name {
            $($(#[$attr])* #[serde(rename = $value)] $variant),+
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Scalar;

                impl Visitor<'_> for Scalar {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a Yocto configuration string")
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                        value.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(Scalar)
            }
        }

        impl $name {
            /// Returns the wire spelling.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value),+
                }
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = $error_type;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => Err($error),
                }
            }
        }
    };
}

string_enum!(
    /// The type of content provided by a Yocto project.
    YoctoRole, YoctoKindError, YoctoKindError::Role;
    /// A repository containing Yocto layer metadata.
    Layer = "layer",
    /// A repository supplying the BitBake tool.
    Bitbake = "bitbake",
    /// A project composing layers into build targets.
    Composition = "composition",
);

string_enum!(
    /// The role of a generated package in a Yocto project.
    YoctoPackageKind, YoctoKindError, YoctoKindError::Package;
    /// A discovered recipe.
    Recipe = "recipe",
    /// A discovered recipe append.
    Append = "append",
    /// A generated image target.
    Image = "image",
    /// A generated SDK target.
    Sdk = "sdk",
);

/// A relative source directory without traversal or ambiguous separators.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[serde(try_from = "String")]
pub struct LayerPath(String);

impl LayerPath {
    /// Returns the slash-separated relative path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for LayerPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An invalid Yocto source directory.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("invalid relative Yocto layer path")]
pub struct LayerPathError;

impl TryFrom<String> for LayerPath {
    type Error = LayerPathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_layer_path(&value) {
            Ok(Self(value))
        } else {
            Err(LayerPathError)
        }
    }
}

impl FromStr for LayerPath {
    type Err = LayerPathError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if is_layer_path(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(LayerPathError)
        }
    }
}

impl Serialize for LayerPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

fn is_layer_path(value: &str) -> bool {
    !value.starts_with('-')
        && !value.chars().any(|c| c.is_control() || c == '\\')
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

string_enum!(
    /// Supported Yocto release series.
    YoctoRelease, YoctoConfigError, YoctoConfigError::Schema;
    /// Yocto 4.0 LTS.
    Kirkstone = "kirkstone",
    /// Yocto 5.0 LTS.
    Scarthgap = "scarthgap",
);

/// The BitBake project used to run the build.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct YoctoBitbake {
    /// Project providing the BitBake repository.
    pub project: ProjectName,
}

/// Machine configuration for a single OBS repository.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct YoctoRepository {
    /// BitBake machine identifier.
    pub machine: String,
}

string_enum!(
    /// The package feed format for a Yocto composition.
    YoctoFeedFormat, YoctoConfigError, YoctoConfigError::Schema;
    /// RPM packages.
    Rpm = "rpm",
    /// IPK packages.
    Ipk = "ipk",
);

/// Optional package feed configuration for the project.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct YoctoFeed {
    /// Whether feed publication was requested.
    #[serde(deserialize_with = "strict_bool")]
    pub enabled: bool,
    /// Package format.
    pub format: YoctoFeedFormat,
}

/// A validated Yocto composition document.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct YoctoConfig {
    /// Document schema version.
    pub version: u32,
    /// Yocto release series for the composition.
    pub release: YoctoRelease,
    /// BitBake tool source.
    pub bitbake: YoctoBitbake,
    /// BitBake distro identifier.
    pub distro: String,
    /// Build repositories and their machines.
    pub repositories: BTreeMap<RepoName, YoctoRepository>,
    /// BitBake targets, including optional `:do_task` suffixes.
    pub targets: Vec<String>,
    /// Package feed, if configured.
    pub feed: Option<YoctoFeed>,
    /// Project-level overrides of source commits.
    #[serde(default)]
    pub pins: BTreeMap<ProjectName, CommitSha>,
    /// Literal BitBake configuration text, passed through without validation.
    pub conf: Option<String>,
}

impl fmt::Debug for YoctoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoConfig")
            .field("version", &self.version)
            .field("release", &self.release)
            .finish_non_exhaustive()
    }
}

/// An invalid Yocto composition, with diagnostics that do not echo the input.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum YoctoConfigError {
    /// The YAML document is larger than 256 KiB.
    #[error("Yocto configuration exceeds 256 KiB")]
    DocumentSize,
    /// The value of `conf` is larger than 64 KiB.
    #[error("Yocto conf exceeds 64 KiB")]
    ConfSize,
    /// The document is not valid Yocto YAML or does not match the schema.
    #[error("invalid Yocto YAML or configuration fields")]
    Schema,
    /// Multiple documents or no document were found.
    #[error("expected one Yocto YAML document")]
    DocumentCount,
    /// The YAML contains an explicit tag, anchor, or alias.
    #[error("Yocto YAML does not support tags, anchors, or aliases")]
    YamlProperties,
    /// A collection was nested more than eight levels deep.
    #[error("Yocto YAML exceeds the maximum nesting depth of 8")]
    Depth,
    /// The document uses a schema version other than 1.
    #[error("unsupported Yocto configuration version; expected 1")]
    Version,
    /// The distro is not a valid BitBake identifier.
    #[error("invalid Yocto distro")]
    Distro,
    /// A machine is not a valid BitBake identifier.
    #[error("invalid Yocto machine")]
    Machine,
    /// A target is not a valid BitBake target and optional task.
    #[error("invalid Yocto target; expected name or name:do_task")]
    Target,
    /// There are too many repositories.
    #[error("Yocto configuration exceeds 64 repositories")]
    Repositories,
    /// There are too many targets.
    #[error("Yocto configuration exceeds 256 targets")]
    Targets,
    /// There are too many pins.
    #[error("Yocto configuration exceeds 256 pins")]
    Pins,
}

impl YoctoConfig {
    /// Parses a versioned Yocto YAML document.
    ///
    /// # Errors
    ///
    /// Rejects malformed, ambiguous, oversized, or unsupported documents.
    pub fn parse(text: &str) -> Result<Self, YoctoConfigError> {
        use YoctoConfigError as Error;

        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::DocumentSize);
        }
        validate_yaml_events(text)?;
        let options = serde_saphyr::options! {
            strict_booleans: true,
            merge_keys: MergeKeyPolicy::Error,
        };
        // Inspect the common version field before requiring any v1-specific fields.
        #[derive(Deserialize)]
        struct DocumentVersion {
            version: u64,
        }
        let header: DocumentVersion = serde_saphyr::from_str_with_options(text, options.clone())
            .map_err(|_| Error::Schema)?;
        if header.version != 1 {
            return Err(Error::Version);
        }
        let config: Self =
            serde_saphyr::from_str_with_options(text, options).map_err(|_| Error::Schema)?;
        if config
            .conf
            .as_ref()
            .is_some_and(|conf| conf.len() > MAX_CONF_BYTES)
        {
            return Err(Error::ConfSize);
        }
        if config.repositories.len() > MAX_REPOSITORIES {
            return Err(Error::Repositories);
        }
        if config.targets.len() > MAX_TARGETS {
            return Err(Error::Targets);
        }
        if config.pins.len() > MAX_PINS {
            return Err(Error::Pins);
        }
        if !bitbake_name(&config.distro) {
            return Err(Error::Distro);
        }
        if config
            .repositories
            .values()
            .any(|repo| !bitbake_name(&repo.machine))
        {
            return Err(Error::Machine);
        }
        if config.targets.iter().any(|target| !bitbake_target(target)) {
            return Err(Error::Target);
        }
        Ok(config)
    }
}

fn validate_yaml_events(text: &str) -> Result<(), YoctoConfigError> {
    use YoctoConfigError as Error;

    let mut documents = 0;
    let mut depth = 0usize;
    let mut parser = Parser::new_from_str(text);
    while let Some(result) = parser.next_event() {
        let (event, _) = result.map_err(|_| Error::Schema)?;
        match event {
            Event::DocumentStart { .. } => {
                documents += 1;
                if documents > 1 {
                    return Err(Error::DocumentCount);
                }
            }
            Event::Alias { .. } | Event::UnresolvedAlias { .. } | Event::Anchor { .. } => {
                return Err(Error::YamlProperties);
            }
            Event::Scalar { anchor_id, tag, .. } => {
                if anchor_id != 0 || tag.is_some() {
                    return Err(Error::YamlProperties);
                }
            }
            Event::MappingStart { anchor_id, tag, .. }
            | Event::SequenceStart { anchor_id, tag, .. } => {
                if anchor_id != 0 || tag.is_some() {
                    return Err(Error::YamlProperties);
                }
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::Depth);
                }
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                depth = depth.checked_sub(1).ok_or(Error::Schema)?;
            }
            _ => {}
        }
    }
    if documents != 1 {
        return Err(Error::DocumentCount);
    }
    Ok(())
}

fn strict_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    struct Boolean;

    impl Visitor<'_> for Boolean {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a YAML boolean")
        }

        fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
            Ok(value)
        }
    }

    deserializer.deserialize_any(Boolean)
}

fn bitbake_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && bytes.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

fn bitbake_target(value: &str) -> bool {
    let (name, task) = match value.split_once(':') {
        Some((name, task)) => (name, Some(task)),
        None => (value, None),
    };
    bitbake_name(name.strip_prefix("virtual/").unwrap_or(name))
        && task.is_none_or(|task| {
            task.strip_prefix("do_").is_some_and(|name| {
                !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            })
        })
}
