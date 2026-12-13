//! Recipe type selection and package-scoped inputs shared by build backends.

pub mod apk;
pub mod arch;
pub mod deb;
mod ifs;
mod text;
#[cfg(kani)]
mod verification;

use std::{collections::BTreeMap, fmt};

use bstr::BString;
use serde::{Serialize, Serializer, ser::SerializeMap};
use thiserror::Error;

use crate::{
    macros::IncludeResolver,
    prjconf::BuildConfig,
    spec::{SpecError, SpecOptions, SpecParser},
};

/// Types recognized by the pinned obs-build `Build::recipe2buildtype`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecipeType {
    /// RPM spec.
    Spec,
    /// Debian source descriptor or control file.
    Dsc,
    /// KIWI image definition.
    Kiwi,
    /// Product compose definition.
    ProductCompose,
    /// Debian live-build definition.
    LiveBuild,
    /// Arch Linux PKGBUILD.
    Arch,
    /// Alpine APKBUILD.
    Apk,
    /// Collax build definition.
    Collax,
    /// Snapcraft configuration.
    Snapcraft,
    /// AppImage configuration.
    Appimage,
    /// Dockerfile.
    Docker,
    /// Fissile configuration.
    Fissile,
    /// OBS preinstall image.
    PreinstallImage,
    /// OBS simple image.
    SimpleImage,
    /// Helm chart.
    Helm,
    /// Flatpak manifest.
    Flatpak,
    /// mkosi configuration.
    Mkosi,
}

impl RecipeType {
    /// Classifies a recipe by its original path, without accessing files.
    #[must_use]
    pub fn from_recipe_name(path: &[u8]) -> Option<Self> {
        if let Some((_, extension)) = split_last(path, b'.') {
            let ty = match extension {
                b"spec" => Some(Self::Spec),
                b"dsc" => Some(Self::Dsc),
                b"kiwi" => Some(Self::Kiwi),
                b"productcompose" => Some(Self::ProductCompose),
                b"livebuild" => Some(Self::LiveBuild),
                _ => None,
            };
            if ty.is_some() {
                return ty;
            }
        }

        let file = basename(path);
        let name = file
            .strip_prefix(b"_service:")
            .and_then(|rest| split_last(rest, b':'))
            .map_or(file, |(_, name)| name);
        match name {
            b"PKGBUILD" => Some(Self::Arch),
            b"APKBUILD" => Some(Self::Apk),
            b"build.collax" => Some(Self::Collax),
            b"snapcraft.yaml" => Some(Self::Snapcraft),
            b"appimage.yml" => Some(Self::Appimage),
            b"Dockerfile" => Some(Self::Docker),
            b"fissile.yml" => Some(Self::Fissile),
            b"_preinstallimage" => Some(Self::PreinstallImage),
            b"simpleimage" => Some(Self::SimpleImage),
            b"Chart.yaml" => Some(Self::Helm),
            b"debian.control" => Some(Self::Dsc),
            b"control"
                if split_last(path, b'/').is_some_and(|(dir, _)| basename(dir) == b"debian") =>
            {
                Some(Self::Dsc)
            }
            _ if name.starts_with(b"Dockerfile.") => Some(Self::Docker),
            _ if [b"flatpak.yaml".as_slice(), b"flatpak.yml", b"flatpak.json"]
                .iter()
                .any(|suffix| name.ends_with(suffix)) =>
            {
                Some(Self::Flatpak)
            }
            _ if name
                .strip_prefix(b"mkosi.")
                .is_some_and(|suffix| suffix == b"conf" || suffix.ends_with(b".conf")) =>
            {
                Some(Self::Mkosi)
            }
            _ => None,
        }
    }

    /// Whether this type has passed the production compatibility gate.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        match self {
            Self::Spec | Self::Dsc | Self::Apk | Self::Arch => true,
            Self::Kiwi
            | Self::ProductCompose
            | Self::LiveBuild
            | Self::Collax
            | Self::Snapcraft
            | Self::Appimage
            | Self::Docker
            | Self::Fissile
            | Self::PreinstallImage
            | Self::SimpleImage
            | Self::Helm
            | Self::Flatpak
            | Self::Mkosi => false,
        }
    }
}

/// Bytes and include resolution associated with one recipe invocation.
#[derive(Clone, Copy, Default)]
pub struct RecipeContext<'src> {
    /// Base package name for `@OBS_PACKAGE@`.
    pub obs_package: Option<&'src [u8]>,
    /// Multibuild flavor for `@BUILD_FLAVOR@`.
    pub build_flavor: Option<&'src [u8]>,
    /// Recipe name used as a fallback for unresolved package names.
    pub recipe_name: Option<&'src [u8]>,
    /// Optional provider of package-local files.
    pub includes: Option<&'src dyn IncludeResolver>,
}

impl fmt::Debug for RecipeContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipeContext")
            .field("obs_package", &self.obs_package)
            .field("build_flavor", &self.build_flavor)
            .field("recipe_name", &self.recipe_name)
            .field("includes", &self.includes.is_some())
            .finish()
    }
}

impl<'src> RecipeContext<'src> {
    /// Derives macro substitutions from the backend package identifier.
    #[must_use]
    pub fn for_package(packid: &'src [u8]) -> Self {
        let multibuild = packid.iter().enumerate().any(|(index, byte)| {
            *byte == b':'
                && index + 1 < packid.len()
                && !matches!(&packid[..index], b"_product" | b"_patchinfo")
        });
        let (package, flavor) = match split_last(packid, b':') {
            Some((package, flavor)) if multibuild => (package, Some(flavor)),
            _ => (packid, None),
        };
        Self {
            obs_package: Some(package),
            build_flavor: flavor,
            ..Self::default()
        }
    }
}

/// Resolves includes against a single revision's file manifest.
///
/// The loader receives only real manifest filenames, never directive paths.
#[derive(Debug)]
pub struct PackageIncludes<'src, F> {
    files: BTreeMap<&'src [u8], u64>,
    aliases: BTreeMap<&'src [u8], &'src [u8]>,
    read: F,
}

/// The OBS backend ignores include files larger than 100,000 bytes.
const MAX_PACKAGE_INCLUDE: u64 = 100_000;

impl<'src, F> PackageIncludes<'src, F>
where
    F: Fn(&[u8]) -> Option<BString>,
{
    /// Indexes the revision's real file names and sizes without loading contents.
    pub fn new(files: impl IntoIterator<Item = (&'src [u8], u64)>, read: F) -> Self {
        let files: BTreeMap<_, _> = files
            .into_iter()
            .filter(|(name, _)| !name.contains(&b'/') && !matches!(*name, b"" | b"." | b".."))
            .collect();
        let mut aliases = BTreeMap::new();
        if files.contains_key(b"_service".as_slice()) {
            for &name in files.keys() {
                if let Some((_, alias)) = name
                    .strip_prefix(b"_service:")
                    .and_then(|rest| split_last(rest, b':'))
                {
                    aliases.insert(alias, name);
                }
            }
        }
        Self {
            files,
            aliases,
            read,
        }
    }
}

impl<F: Fn(&[u8]) -> Option<BString>> IncludeResolver for PackageIncludes<'_, F> {
    fn resolve(&self, name: &[u8]) -> Option<BString> {
        let name = basename(name);
        let real = if name == b"_service" {
            name
        } else if let Some(&real) = self.aliases.get(name) {
            real
        } else {
            if !self.aliases.is_empty()
                && name
                    .strip_prefix(b"_service:")
                    .is_some_and(|rest| rest.contains(&b':'))
            {
                return None;
            }
            name
        };
        if matches!(real, b"" | b"0") || *self.files.get(real)? > MAX_PACKAGE_INCLUDE {
            return None;
        }
        (self.read)(real).filter(|contents| contents.len() as u64 <= MAX_PACKAGE_INCLUDE)
    }
}

fn basename(path: &[u8]) -> &[u8] {
    split_last(path, b'/').map_or(path, |(_, file)| file)
}

fn split_last(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().rposition(|&byte| byte == delimiter)?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

/// A remote source asset recognized in RPM metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RemoteAsset {
    /// Remote URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<BString>,
    /// Digest including its algorithm prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<BString>,
    /// Expected local name of the fetched asset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<BString>,
    /// Renamed local file used by the recipe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finalfile: Option<BString>,
}

/// Recipe metadata consumed by source services and build scheduling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RecipeInfo {
    /// Main package name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<BString>,
    /// Package epoch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<BString>,
    /// Package version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<BString>,
    /// Package release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<BString>,
    /// Distribution tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disttag: Option<BString>,
    /// Main package URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<BString>,
    /// Main package summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<BString>,
    /// Main description, when requested and present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<BString>,
    /// Build target override for the current architecture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_target: Option<BString>,
    /// Build counter synchronization tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bcnt_sync_tag: Option<BString>,
    /// Package outputs in source order, including the main package when specified.
    pub subpacks: Vec<BString>,
    /// Build dependency expressions in source order.
    pub deps: Vec<BString>,
    /// De-duplicated pre- and post-install dependencies.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prereqs: Vec<BString>,
    /// Dependencies needed only for a native build.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub onlynative: Vec<BString>,
    /// Dependencies also needed for a native build.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alsonative: Vec<BString>,
    /// Build constraints in source order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub build_constraints: Vec<BString>,
    /// Architecture allowlist; an explicit empty list allows no architectures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclarch: Option<Vec<BString>>,
    /// Architecture denylist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badarch: Option<Vec<BString>>,
    /// Whether dependency extraction depends on configuration.
    pub config_dependent: bool,
    /// Whether subpackages have different versions.
    pub multiversion: bool,
    /// Whether the build explicitly requires native execution.
    pub native_build: bool,
    /// Whether outputs should be excluded from build inputs.
    pub no_use_for_build: bool,
    /// Source values indexed by their upstream tag, including the tag number.
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "serialize_tags"
    )]
    pub sources: BTreeMap<BString, BString>,
    /// Patch values indexed by their upstream tag, including the legacy `patch` tag.
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "serialize_tags"
    )]
    pub patches: BTreeMap<BString, BString>,
    /// Subpackage URLs indexed by their one-based preamble order.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub urls: BTreeMap<usize, BString>,
    /// Icons by preamble order; index zero denotes the main package.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub icons: BTreeMap<usize, Vec<BString>>,
    /// Remote assets in source order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remote_assets: Vec<RemoteAsset>,
    /// Sorted asset moves in `directory/file` form.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub move_assets: Vec<BString>,
    /// Sorted asset directories.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dir_assets: Vec<BString>,
    /// Retained nonfatal diagnostics in parser order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<BString>,
    /// Additional diagnostics omitted after the parser reached its retention limit.
    #[serde(skip_serializing_if = "is_zero")]
    pub suppressed_diagnostics: usize,
    /// PKGBUILD source arrays by variable name (`source`, `source_i686`,
    /// `source_x86_64`); an empty array is kept when the variable is set.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub source_lists: BTreeMap<BString, Vec<BString>>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn serialize_tags<S: Serializer>(
    tags: &BTreeMap<BString, BString>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::Error as _;
    let mut map = serializer.serialize_map(Some(tags.len()))?;
    for (tag, value) in tags {
        map.serialize_entry(
            str::from_utf8(tag.as_slice()).map_err(S::Error::custom)?,
            value,
        )?;
    }
    map.end()
}

/// Resource use charged by one Debian, PKGBUILD, or APKBUILD parse.
///
/// Metrics not tracked by the selected parser are zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct RecipeUsage {
    /// Bytes in the original recipe, even if rejected before parsing.
    pub input_bytes: usize,
    /// Arch and Alpine work units: reads, scans, expansion output and Alpine glob work.
    pub expansion_bytes: usize,
    /// Highest nesting depth entered during shell expansion.
    pub max_depth: usize,
    /// APKBUILD line visits charged, including loop replays and continuations.
    pub line_visits: usize,
    /// APKBUILD glob compilation charges, including recompilation after eviction.
    pub glob_compilations: usize,
}

impl RecipeUsage {
    /// Retains the high-water mark for each metric across independent parses.
    pub fn accumulate_max(&mut self, sample: Self) {
        self.input_bytes = self.input_bytes.max(sample.input_bytes);
        self.expansion_bytes = self.expansion_bytes.max(sample.expansion_bytes);
        self.max_depth = self.max_depth.max(sample.max_depth);
        self.line_visits = self.line_visits.max(sample.line_visits);
        self.glob_compilations = self.glob_compilations.max(sample.glob_compilations);
    }
}

/// A recipe type was disabled or its parser could not safely finish.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RecipeError {
    /// The selected type is not enabled for production parsing.
    #[error("recipe type {0:?} is not enabled")]
    Unsupported(RecipeType),
    /// The spec parser rejected the input.
    #[error(transparent)]
    Spec(#[from] SpecError),
    /// The recipe is one on which upstream obs-build dies.
    #[error("malformed recipe: {0}")]
    Malformed(&'static str),
    /// The recipe or its evaluation exceeded the parser's limits.
    #[error("recipe parsing resource limit exceeded")]
    ResourceLimit,
}

/// Reusable parser bound to a build configuration and an enabled recipe type.
#[derive(Debug)]
pub struct RecipeParser<'cfg> {
    kind: ParserKind<'cfg>,
}

#[derive(Debug)]
enum ParserKind<'cfg> {
    Spec(SpecParser<'cfg>),
    Dsc(&'cfg BuildConfig),
    Arch(&'cfg BuildConfig),
    Apk(&'cfg BuildConfig),
}

impl<'cfg> RecipeParser<'cfg> {
    /// Initializes the parser for this configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RecipeError::Unsupported`] for disabled recipe types.
    pub fn new(ty: RecipeType, config: &'cfg BuildConfig) -> Result<Self, RecipeError> {
        if !ty.is_enabled() {
            return Err(RecipeError::Unsupported(ty));
        }
        let kind = match ty {
            RecipeType::Spec => ParserKind::Spec(SpecParser::new(config)),
            RecipeType::Dsc => ParserKind::Dsc(config),
            RecipeType::Arch => ParserKind::Arch(config),
            RecipeType::Apk => ParserKind::Apk(config),
            _ => return Err(RecipeError::Unsupported(ty)),
        };
        Ok(Self { kind })
    }

    /// Parses using the OBS backend's compatibility profile.
    ///
    /// # Errors
    ///
    /// Returns an error if the parser exceeds its resource limits or the
    /// recipe is one upstream rejects.
    pub fn parse(&self, input: &[u8], ctx: &RecipeContext<'_>) -> Result<RecipeInfo, RecipeError> {
        match &self.kind {
            ParserKind::Spec(spec) => Ok(spec.parse(input, ctx, SpecOptions::obs_backend())?),
            ParserKind::Dsc(config) => deb::parse(config, input),
            ParserKind::Arch(config) => arch::parse(config, input),
            ParserKind::Apk(config) => apk::parse(config, input),
        }
    }
}

/// Parses a single recipe using the OBS backend's compatibility profile.
///
/// # Errors
///
/// Returns an error for disabled types or when parsing exceeds resource limits.
pub fn parse_typed(
    ty: RecipeType,
    config: &BuildConfig,
    input: &[u8],
    ctx: &RecipeContext<'_>,
) -> Result<RecipeInfo, RecipeError> {
    RecipeParser::new(ty, config)?.parse(input, ctx)
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RecipeParser<'_>>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_upstream_dispatch() {
        use RecipeType::*;
        let cases = [
            ("p/_service:gen:p.spec", Some(Spec)),
            ("p.dsc", Some(Dsc)),
            ("p.kiwi", Some(Kiwi)),
            ("p.productcompose", Some(ProductCompose)),
            ("p.livebuild", Some(LiveBuild)),
            ("p/_service:gen:PKGBUILD", Some(Arch)),
            ("APKBUILD", Some(Apk)),
            ("build.collax", Some(Collax)),
            ("snapcraft.yaml", Some(Snapcraft)),
            ("appimage.yml", Some(Appimage)),
            ("Dockerfile.", Some(Docker)),
            ("fissile.yml", Some(Fissile)),
            ("_preinstallimage", Some(PreinstallImage)),
            ("simpleimage", Some(SimpleImage)),
            ("Chart.yaml", Some(Helm)),
            ("p-flatpak.json", Some(Flatpak)),
            ("debian.control", Some(Dsc)),
            ("p/debian/control", Some(Dsc)),
            ("mkosi.debug.conf", Some(Mkosi)),
            ("mkosi..conf", Some(Mkosi)),
            ("Containerfile", None),
            ("control", None),
            ("r/p.SPEC", None),
        ];
        for (name, expected) in cases {
            assert_eq!(
                RecipeType::from_recipe_name(name.as_bytes()),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn package_flavor_is_split_except_for_special_packages() {
        for (id, package, flavor) in [
            ("pkg:flavor", "pkg", Some("flavor")),
            ("pkg:variant:flavor", "pkg:variant", Some("flavor")),
            ("pkg:", "pkg:", None),
            ("_product:flavor", "_product:flavor", None),
            ("_patchinfo:flavor", "_patchinfo:flavor", None),
        ] {
            let ctx = RecipeContext::for_package(id.as_bytes());
            assert_eq!(ctx.obs_package, Some(package.as_bytes()), "{id}");
            assert_eq!(ctx.build_flavor, flavor.map(str::as_bytes), "{id}");
        }
    }

    #[test]
    fn includes_load_only_the_selected_revision_file() {
        let files = [
            (b"_service".as_slice(), 1),
            (b"_service:a:local", 2),
            (b"_service:z:local", 3),
            (b"_service:z:covered", MAX_PACKAGE_INCLUDE + 1),
            (b"local", 4),
            (b"covered", 4),
            (b"boundary", MAX_PACKAGE_INCLUDE),
            (b"too-large", MAX_PACKAGE_INCLUDE + 1),
            (b"nested/outside", 1),
        ];
        let includes = PackageIncludes::new(files, |name| Some(BString::from(name)));
        assert_eq!(
            includes.resolve(b"../../local"),
            Some(BString::from("_service:z:local"))
        );
        assert_eq!(
            includes.resolve(b"_service"),
            Some(BString::from("_service"))
        );
        assert_eq!(includes.resolve(b"_service:z:local"), None);
        assert_eq!(
            includes.resolve(b"boundary"),
            Some(BString::from("boundary"))
        );
        assert_eq!(includes.resolve(b"too-large"), None);
        assert_eq!(includes.resolve(b"covered"), None);
        assert_eq!(includes.resolve(b"nested/outside"), None);
    }
}
