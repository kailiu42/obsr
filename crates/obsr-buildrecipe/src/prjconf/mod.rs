//! Byte-preserving OBS project configuration parsing and composition.

mod combine;
mod concat;
mod directives;
mod format;
mod search_path;
mod substitute;
#[cfg(kani)]
mod verification;

use std::collections::{BTreeMap, BTreeSet};

use bstr::BString;
use serde::{Serialize, Serializer};

pub use combine::combine_configs;
pub use concat::{
    BuildConfigContext, ConfigLayer, concat_configs, concat_configs_for_arches, merged_config,
    split_reset,
};
pub use directives::{read_config, read_obsr_config};
pub use format::{RepositoryFormat, effective_format};
pub use search_path::SearchPath;
pub(crate) use substitute::default_substitute;

/// Parsed project configuration, including the macro definitions used by recipes.
///
/// List order and duplicate handling follow obs-build. Byte strings serialize as
/// byte sequences, with byte-keyed maps represented as sorted key/value pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BuildConfig {
    /// Build architecture passed to [`read_config`].
    pub arch: BString,
    /// Packages unpacked before entering the build environment.
    pub preinstall: Vec<BString>,
    /// Additional packages preinstalled for VM builds.
    pub vminstall: Vec<BString>,
    /// Packages required by the build environment.
    pub required: Vec<BString>,
    /// Packages needed for build setup, but not for dependency tracking.
    pub support: Vec<BString>,
    /// Exceptions to local subpackage filtering.
    pub keep: Vec<BString>,
    /// Provider preferences, in priority order.
    pub prefer: Vec<BString>,
    /// Global and package-specific dependency exclusions.
    pub ignore: Vec<BString>,
    /// Globally or mutually conflicting packages.
    pub conflict: Vec<BString>,
    /// Preinstalled packages whose installation scripts should run.
    pub runscripts: Vec<BString>,
    /// Packages excluded from rebuild dependency tracking.
    pub ignorerebuild: Vec<BString>,
    /// Packages also required on the host architecture when cross-building.
    pub alsonative: Vec<BString>,
    /// Packages only required on the host architecture when cross-building.
    pub onlynative: Vec<BString>,
    /// Repository metadata formats.
    pub repotype: Vec<BString>,
    /// Repository pattern formats.
    pub patterntype: Vec<BString>,
    /// Build constraints, one entry per directive.
    pub constraint: Vec<BString>,
    /// Ordered dependency expansion flags.
    pub expandflags: Vec<BString>,
    /// Ordered build flags.
    pub buildflags: Vec<BString>,
    /// Ordered publish flags.
    pub publishflags: Vec<BString>,
    /// Repository URLs.
    pub repourl: Vec<BString>,
    /// Registry URLs.
    pub registryurl: Vec<BString>,
    /// Asset URLs.
    pub assetsurl: Vec<BString>,
    /// The most recent publish filter.
    pub publishfilter: Vec<BString>,

    /// Dependency substitution rules without version propagation markers.
    #[serde(serialize_with = "serialize_map")]
    pub substitute: BTreeMap<BString, Vec<BString>>,
    /// Dependency replacements with a flag for inheriting the original version.
    #[serde(serialize_with = "serialize_map")]
    pub substitute_vers: BTreeMap<BString, Vec<(BString, bool)>>,
    /// Package providers for file dependencies.
    #[serde(serialize_with = "serialize_map")]
    pub fileprovides: BTreeMap<BString, Vec<BString>>,
    /// Export patterns and their allowed repositories.
    #[serde(serialize_with = "serialize_map")]
    pub exportfilter: BTreeMap<BString, Vec<BString>>,
    /// Compiler flags by architecture.
    #[serde(serialize_with = "serialize_map")]
    pub optflags: BTreeMap<BString, BString>,
    /// Package ordering rules.
    #[serde(serialize_with = "serialize_map")]
    pub order: BTreeMap<BString, u8>,
    /// Lookup set for provider preferences.
    #[serde(serialize_with = "serialize_set")]
    pub preferh: BTreeSet<BString>,
    /// Lookup set for both package-specific and global dependency exclusions.
    #[serde(serialize_with = "serialize_set")]
    pub ignoreh: BTreeSet<BString>,
    /// Symmetric package conflicts; `:` is the key for unconditional conflicts.
    #[serde(serialize_with = "serialize_map")]
    pub conflicth: BTreeMap<BString, Vec<BString>>,

    /// The explicit or inferred recipe system, or `UNDEFINED`.
    #[serde(rename = "type")]
    pub recipe_type: BString,
    /// The explicit or inferred binary package format, or `UNDEFINED`.
    pub binarytype: BString,
    /// The explicitly configured build engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buildengine: Option<BString>,
    /// Primary package release template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<BString>,
    /// All release templates on the most recent `Release:` line.
    #[serde(rename = "release@", skip_serializing_if = "Option::is_none")]
    pub release_templates: Option<Vec<BString>>,
    /// Initial check-in counter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cicntstart: Option<BString>,
    /// Command configured to calculate release strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub releaseprg: Option<BString>,
    /// Suffix appended to releases.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub releasesuffix: Option<BString>,
    /// Target override, including any arguments after the architecture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<BString>,
    /// Host architecture override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostarch: Option<BString>,
    /// Single-artifact export policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub singleexport: Option<BString>,
    /// Verbatim contents of the retained `Macros:` blocks.
    pub rawmacros: BString,
    /// Effective recipe macro definitions: built-ins, target, and user defaults.
    pub macros: Vec<BString>,
    /// Sorted unique values supplied by expansion `module:` flags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<BString>>,
    /// A preprocessing error or a misplaced `FromScratch:` declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<BString>,
    /// Unknown directive diagnostics in input order.
    pub warnings: Vec<BString>,

    #[serde(serialize_with = "serialize_map")]
    expandflag_values: BTreeMap<BString, FlagValue>,
    #[serde(serialize_with = "serialize_map")]
    buildflag_values: BTreeMap<BString, FlagValue>,
    #[serde(serialize_with = "serialize_map")]
    publishflag_values: BTreeMap<BString, FlagValue>,
}

/// The value of a project flag, distinguishing a bare name from an argument.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlagValue {
    /// The flag appeared without an argument.
    Enabled,
    /// The explicit argument, which may be empty.
    Value(BString),
}

impl FlagValue {
    /// Returns the text value used by consumers of the config.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Enabled => b"1",
            Self::Value(value) => value.as_ref(),
        }
    }

    /// Returns whether the flag enabled a behavior in obs-build.
    #[must_use]
    pub fn is_truthy(&self) -> bool {
        truthy(self.as_bytes())
    }
}

impl Serialize for FlagValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Enabled => serializer.serialize_u8(1),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

impl BuildConfig {
    /// Looks up the last retained value of an expansion flag.
    #[must_use]
    pub fn expandflag(&self, name: &[u8]) -> Option<&FlagValue> {
        self.expandflag_values.get(name)
    }

    /// Looks up the last retained value of a build flag.
    #[must_use]
    pub fn buildflag(&self, name: &[u8]) -> Option<&FlagValue> {
        self.buildflag_values.get(name)
    }

    /// Looks up the last retained value of a publish flag.
    #[must_use]
    pub fn publishflag(&self, name: &[u8]) -> Option<&FlagValue> {
        self.publishflag_values.get(name)
    }
}

impl Default for BuildConfig {
    fn default() -> Self {
        read_config(b"", b"")
    }
}

/// Adds a recipe macro, with the same definition syntax as `DistMacro:`.
pub fn add_distmacro(config: &mut BuildConfig, name_value: &[u8]) {
    let mut definition = define_macro(b"", name_value);
    definition.push(b'\n');
    config.macros.push(definition);
}

/// Returns the last explicit target CPU and OS definitions without expanding macros.
#[must_use]
pub fn get_target_arch_os(config: &BuildConfig) -> (Option<&[u8]>, Option<&[u8]>) {
    fn target_value<'line>(line: &'line [u8], prefix: &[u8]) -> Option<&'line [u8]> {
        let tail = line.strip_prefix(prefix)?;
        tail.split(|&b| crate::perl::is_space(b))
            .next()
            .filter(|value| !value.is_empty())
    }

    let arch = config
        .macros
        .iter()
        .rev()
        .find_map(|line| target_value(line.as_ref(), b"%define _target_cpu "));
    let os = config
        .macros
        .iter()
        .rev()
        .find_map(|line| target_value(line.as_ref(), b"%define _target_os "));
    (arch, os)
}

fn define_macro(name: &[u8], value: &[u8]) -> BString {
    let mut line = Vec::with_capacity(b"%define ".len() + name.len() + value.len());
    line.extend_from_slice(b"%define ");
    line.extend_from_slice(name);
    line.extend_from_slice(value);
    line.into()
}

fn truthy(value: &[u8]) -> bool {
    !value.is_empty() && value != b"0"
}

fn trim_space_start(bytes: &[u8]) -> &[u8] {
    &bytes[bytes
        .iter()
        .position(|&b| !crate::perl::is_space(b))
        .unwrap_or(bytes.len())..]
}

fn serialize_map<S: Serializer, V: Serialize>(
    map: &BTreeMap<BString, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(map)
}

fn serialize_set<S: Serializer>(set: &BTreeSet<BString>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(set.iter().map(|key| (key, 1_u8)))
}
