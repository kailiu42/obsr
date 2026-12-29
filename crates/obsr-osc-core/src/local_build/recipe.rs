//! Local recipe selection and buildinfo upload bodies.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};

use obsr_model::types::FileName;
use sha2::{Digest, Sha256};
use thiserror::Error;

// The scheduler's maximum buildinfo upload, including any archive overhead.
const MAX_UPLOAD: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 1024;
const MAX_BASENAME: usize = 255;

const MAGIC: &[u8] = b"070701";
const HEADER_LEN: usize = 110;
const FILE_SIZE_OFFSET: usize = 54;
const BLOCK: usize = 512;
const TRAILER: &str = "TRAILER!!!";
const TRAILER_LEN: usize = (HEADER_LEN + TRAILER.len() + 1).next_multiple_of(4);

/// A local recipe cannot be selected or uploaded.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RecipeError {
    /// The path is not a supported recipe.
    #[error("unsupported build recipe '{0}' (expected .spec, .dsc, PKGBUILD, or APKBUILD)")]
    Unsupported(PathBuf),
    /// More than one recipe matches the requested package and repository.
    #[error("multiple build recipes found: {0}; specify a recipe explicitly")]
    Ambiguous(String),
    /// The effective configuration is invalid or uses an unsupported format.
    #[error("invalid buildconfig: {0}")]
    InvalidConfig(String),
    /// None of the local recipes match the repository format.
    #[error("buildconfig selects {expected}, but local recipes are: {recipes}")]
    FormatMismatch {
        /// Recipe type configured for the target.
        expected: &'static str,
        /// Names of the local recipe candidates.
        recipes: String,
    },
    /// A recipe or sidecar could not be read.
    #[error("cannot read '{path}': {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// The filesystem error.
        source: io::Error,
    },
    /// A path to upload is not a regular file.
    #[error("'{0}' is not a regular file")]
    NotRegular(PathBuf),
    /// The recipe has no contents.
    #[error("build recipe '{0}' is empty")]
    Empty(PathBuf),
    /// A basename cannot be accepted as a newc member by the server.
    #[error("invalid buildinfo archive member name: '{0}'")]
    InvalidName(PathBuf),
    /// A Debian source checksum entry is missing a checksum, size or filename.
    #[error("invalid source checksum entry in '{0}'")]
    InvalidSourceEntry(PathBuf),
    /// The coordinates would introduce path separators into a sidecar name.
    #[error("invalid build target for a _buildenv filename")]
    InvalidTarget,
    /// The archive would exceed the server's entry count limit.
    #[error("buildinfo archive has more than {MAX_MEMBERS} files")]
    TooManyMembers,
    /// The final request body would exceed the server's upload limit.
    #[error("buildinfo upload exceeds 16 MiB")]
    TooLarge,
}

/// Native recipe and binary package families supported for local builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// RPM spec.
    Rpm,
    /// Debian source control file.
    Debian,
    /// Arch PKGBUILD.
    Arch,
    /// Alpine APKBUILD.
    Alpine,
}

impl Kind {
    fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.as_encoded_bytes();
        if name.ends_with(b".spec") {
            Some(Self::Rpm)
        } else if name.ends_with(b".dsc") {
            Some(Self::Debian)
        } else if name == b"PKGBUILD" {
            Some(Self::Arch)
        } else if name == b"APKBUILD" {
            Some(Self::Alpine)
        } else {
            None
        }
    }

    /// Read the effective native recipe family for the target architecture.
    ///
    /// # Errors
    ///
    /// Returns unsupported, conflicting, or unresolved format directives.
    pub fn from_config(arch: &str, bytes: &[u8]) -> Result<Self, RecipeError> {
        config_kind(arch, &String::from_utf8_lossy(bytes))
    }

    fn label(self) -> &'static str {
        match self {
            Self::Rpm => ".spec",
            Self::Debian => ".dsc",
            Self::Arch => "PKGBUILD",
            Self::Alpine => "APKBUILD",
        }
    }
}

#[derive(Clone, Copy, Default)]
enum Directive<'a> {
    #[default]
    Absent,
    Value(&'a str),
    Unknown,
}

impl<'a> Directive<'a> {
    fn get(self, name: &str) -> Result<Option<&'a str>, RecipeError> {
        match self {
            Self::Absent => Ok(None),
            Self::Value(value) => Ok(Some(value)),
            Self::Unknown => Err(RecipeError::InvalidConfig(format!(
                "cannot resolve effective {name}"
            ))),
        }
    }
}

// The public _buildconfig is concatenated, not preprocessed. Evaluate the
// directives that identify its native format; don't guess through conditions
// or macro expansions we can't resolve here.
fn config_kind(arch: &str, text: &str) -> Result<Kind, RecipeError> {
    let mut macros = BTreeMap::from([("_target_cpu", Some(arch))]);
    let mut recipe = Directive::Absent;
    let mut binary = Directive::Absent;
    let mut repository = Directive::Absent;
    let mut preinstall = [Some(false); 4];
    let mut branches = Vec::new();
    let (mut active, mut raw_macros, mut continued) = (Some(true), false, false);
    for line in text.lines() {
        let next_continues = line.ends_with('\\');
        if std::mem::replace(&mut continued, next_continues) {
            continue;
        }
        let line = line.split('#').next().unwrap_or_default().trim();
        if raw_macros {
            raw_macros = !line.eq_ignore_ascii_case(":Macros");
            continue;
        }
        if line.eq_ignore_ascii_case("Macros:") && active == Some(true) {
            raw_macros = true;
            continue;
        }
        if let Some(control) = line.strip_prefix('%') {
            let (keyword, args) = words(control);
            match keyword {
                "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" => {
                    let branch = config_condition(keyword, args, arch, &macros);
                    branches.push((active, branch));
                    active = both(active, branch);
                }
                "elif" | "elifarch" | "elifnarch" | "elifos" | "elifnos" | "else" => {
                    let Some((parent, matched)) = branches.last_mut() else {
                        return Err(RecipeError::InvalidConfig(format!("unexpected %{keyword}")));
                    };
                    let next = if keyword == "else" {
                        Some(true)
                    } else {
                        config_condition(&keyword[2..], args, arch, &macros)
                    };
                    active = both(*parent, both(matched.map(|value| !value), next));
                    *matched = both(matched.map(|value| !value), next.map(|value| !value))
                        .map(|value| !value);
                }
                "endif" => {
                    let Some((parent, _)) = branches.pop() else {
                        return Err(RecipeError::InvalidConfig("unexpected %endif".into()));
                    };
                    active = parent;
                }
                "define" | "global" if active != Some(false) => {
                    let (name, value) = words(args);
                    let value = if active.is_none() || next_continues {
                        None
                    } else if keyword == "global" {
                        expand_value(value, &macros)
                    } else {
                        Some(value)
                    };
                    macros.insert(name, value);
                }
                "undefine" if active == Some(true) => {
                    macros.remove(words(args).0);
                }
                "undefine" if active.is_none() => {
                    macros.insert(words(args).0, None);
                }
                _ => {}
            }
            continue;
        }
        if active == Some(false) {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim_end();
        let value = value.trim();
        let directive = if key.eq_ignore_ascii_case("Type") {
            &mut recipe
        } else if key.eq_ignore_ascii_case("Binarytype") {
            &mut binary
        } else if key.eq_ignore_ascii_case("Repotype") {
            &mut repository
        } else {
            if key.eq_ignore_ascii_case("Preinstall") {
                update_preinstall(&mut preinstall, value, active, &macros);
            }
            continue;
        };
        *directive = if active == Some(true) {
            expand_value(value, &macros).map_or(Directive::Unknown, Directive::Value)
        } else {
            Directive::Unknown
        };
    }
    if !branches.is_empty() {
        return Err(RecipeError::InvalidConfig("missing %endif".into()));
    }

    let binary = binary.get("Binarytype")?.map(|value| words(value).0);
    let kind = match recipe.get("Type")?.map(|value| words(value).0) {
        Some("spec") => Kind::Rpm,
        Some("dsc" | "deb") => Kind::Debian,
        Some("arch") => Kind::Arch,
        Some("apk") => Kind::Alpine,
        Some(other) => {
            return Err(RecipeError::InvalidConfig(format!(
                "unsupported Type: {other:?}"
            )));
        }
        None => match preinstall {
            [Some(true), ..] => Kind::Rpm,
            [Some(false), Some(true), ..] => Kind::Debian,
            [Some(false), Some(false), Some(true), _] => Kind::Arch,
            [Some(false), Some(false), Some(false), Some(true)] => Kind::Alpine,
            [Some(false), Some(false), Some(false), _] if binary == Some("apk") => Kind::Alpine,
            _ => {
                return Err(RecipeError::InvalidConfig(
                    "cannot determine effective Type".into(),
                ));
            }
        },
    };
    let (expected_binary, expected_repo) = match kind {
        Kind::Rpm => ("rpm", "rpm-md"),
        Kind::Debian => ("deb", "debian"),
        Kind::Arch => ("arch", "arch"),
        Kind::Alpine => ("apk", "apk"),
    };
    if let Some(value) = binary
        && value != expected_binary
    {
        return Err(RecipeError::InvalidConfig(format!(
            "conflicting Binarytype: {value:?} (expected {expected_binary:?})"
        )));
    }
    let repository = repository
        .get("Repotype")?
        .filter(|value| !value.is_empty());
    if let Some(value) = repository {
        for format in value.split_ascii_whitespace() {
            let format = format.split(':').next().unwrap_or_default();
            if format != expected_repo && !(kind == Kind::Rpm && format == "rpm-md-legacy") {
                return Err(RecipeError::InvalidConfig(format!(
                    "conflicting Repotype: {format:?} (expected {expected_repo:?})"
                )));
            }
        }
    } else if kind == Kind::Alpine {
        return Err(RecipeError::InvalidConfig(
            "APK format requires explicit Repotype: apk".into(),
        ));
    }
    Ok(kind)
}

fn words(text: &str) -> (&str, &str) {
    text.split_once(char::is_whitespace)
        .map_or((text, ""), |(word, rest)| (word, rest.trim_start()))
}

fn both(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

fn expand_value<'a>(
    mut value: &'a str,
    macros: &BTreeMap<&str, Option<&'a str>>,
) -> Option<&'a str> {
    for _ in 0..16 {
        if !value.contains('%') {
            return Some(value);
        }
        let name = value.strip_prefix("%{")?.strip_suffix('}')?;
        value = match name.strip_prefix('?') {
            Some(name) => macros.get(name).copied().unwrap_or(Some(""))?,
            None => macros.get(name).copied().flatten()?,
        };
    }
    None
}

fn config_condition(
    keyword: &str,
    args: &str,
    arch: &str,
    macros: &BTreeMap<&str, Option<&str>>,
) -> Option<bool> {
    match keyword {
        "if" => {
            for (operator, equal) in [("==", true), ("!=", false)] {
                if let Some((left, right)) = args.split_once(operator) {
                    let left = left.trim();
                    let right = right.trim();
                    let matches = if let (Some(left), Some(right)) =
                        (quoted_value(left), quoted_value(right))
                    {
                        expand_value(left, macros)? == expand_value(right, macros)?
                    } else {
                        number(left, macros)? == number(right, macros)?
                    };
                    return Some(matches == equal);
                }
            }
            number(args, macros).map(|value| value != 0)
        }
        _ => {
            let actual = if keyword.ends_with("arch") {
                arch
            } else {
                "linux"
            };
            let negated = keyword.starts_with("ifn");
            let mut matched = Some(false);
            for word in args.split_ascii_whitespace() {
                if let Some(expanded) = expand_value(word, macros) {
                    if expanded.split_ascii_whitespace().any(|item| item == actual) {
                        return Some(!negated);
                    }
                } else {
                    matched = None;
                }
            }
            matched.map(|value| value != negated)
        }
    }
}

fn quoted_value(value: &str) -> Option<&str> {
    value
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|value| !value.contains('"'))
}

fn number(value: &str, macros: &BTreeMap<&str, Option<&str>>) -> Option<i64> {
    if let Some(optional) = value
        .strip_prefix('0')
        .filter(|rest| rest.starts_with("%{?"))
    {
        let expanded = expand_value(optional, macros)?;
        return if expanded.is_empty() {
            Some(0)
        } else if expanded.bytes().all(|byte| byte.is_ascii_digit()) {
            expanded.parse().ok()
        } else {
            None
        };
    }
    expand_value(value, macros)?.parse().ok()
}

fn update_preinstall(
    packages: &mut [Option<bool>; 4],
    value: &str,
    active: Option<bool>,
    macros: &BTreeMap<&str, Option<&str>>,
) {
    for token in value.split_ascii_whitespace() {
        let Some(expanded) = expand_value(token, macros) else {
            packages.fill(None);
            continue;
        };
        for item in expanded.split_ascii_whitespace() {
            if item == "!*" {
                packages.fill(active.map(|_| false));
                continue;
            }
            let (name, adding) = item
                .strip_prefix('!')
                .map_or((item, true), |name| (name, false));
            for (package, present) in ["rpm", "debianutils", "pacman", "apk-tools"]
                .into_iter()
                .zip(&mut *packages)
            {
                if name == package && *present != Some(adding) {
                    *present = active.map(|_| adding);
                }
            }
        }
    }
}

/// Recognize upstream recipe names, including types the scheduler does not yet upload.
#[must_use]
pub fn is_recipe(path: &Path) -> bool {
    let Some(name) = path.file_name().map(std::ffi::OsStr::as_encoded_bytes) else {
        return false;
    };
    matches!(
        name,
        b"appimage.yml"
            | b"APKBUILD"
            | b"PKGBUILD"
            | b"build.collax"
            | b"Containerfile"
            | b"debian.control"
            | b"Dockerfile"
            | b"fissile.yml"
            | b"Chart.yaml"
            | b"_preinstallimage"
            | b"simpleimage"
            | b"snapcraft.yaml"
    ) || [b"Containerfile.".as_slice(), b"Dockerfile.", b"mkosi."]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || [
            b".spec".as_slice(),
            b".dsc",
            b".kiwi",
            b".livebuild",
            b".productcompose",
            b"flatpak.yaml",
            b"flatpak.yml",
            b"flatpak.json",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// A local recipe selected for buildinfo upload and local execution.
#[derive(Debug)]
pub struct Recipe {
    path: PathBuf,
    kind: Kind,
}

impl Recipe {
    /// Path of the selected local recipe.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Native package family used by the selected recipe.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Start the snapshot fingerprint before the buildinfo request consumes the upload.
    #[must_use]
    pub fn fingerprint(
        &self,
        checkout: &Path,
        config: &[u8],
        upload: &[u8],
    ) -> SnapshotFingerprint {
        let mut digest = Sha256::new();
        for path in [checkout, &self.path] {
            digest.update((path.components().count() as u64).to_le_bytes());
            for component in path.components() {
                let bytes = component.as_os_str().as_encoded_bytes();
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(bytes);
            }
        }
        for bytes in [self.kind.label().as_bytes(), config, upload] {
            digest.update((bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
        SnapshotFingerprint(digest)
    }
}

/// Digest state binding buildinfo to a specific checkout, recipe, config and upload.
#[derive(Debug)]
pub struct SnapshotFingerprint(Sha256);

impl SnapshotFingerprint {
    /// Include the unparsed buildinfo bytes and finish the snapshot fingerprint.
    #[must_use]
    pub fn finish(mut self, info: &[u8]) -> [u8; 32] {
        self.0.update((info.len() as u64).to_le_bytes());
        self.0.update(info);
        self.0.finalize().into()
    }
}

/// Local recipe candidates, before repository format and naming preferences are applied.
#[derive(Debug)]
pub struct Recipes(Vec<Recipe>);

impl Recipes {
    /// Use an explicit path without inspecting other filenames in its directory.
    ///
    /// # Errors
    ///
    /// Returns unsupported recipes and errors inspecting the explicit path.
    pub fn explicit(path: PathBuf) -> Result<Self, RecipeError> {
        let kind = Kind::from_path(&path).ok_or_else(|| RecipeError::Unsupported(path.clone()))?;
        if !fs::metadata(&path)
            .map_err(|source| io_error(&path, source))?
            .is_file()
        {
            return Err(RecipeError::NotRegular(path));
        }
        Ok(Self(vec![Recipe { path, kind }]))
    }

    /// Discover the directory's supported local recipe candidates.
    ///
    /// # Errors
    ///
    /// Returns errors inspecting the directory and candidates, or an unsupported recipe
    /// error when none of the local recipes is supported.
    pub fn discover(directory: &Path) -> Result<Self, RecipeError> {
        let mut recipes = Vec::new();
        let mut unsupported: Option<PathBuf> = None;
        for entry in fs::read_dir(directory).map_err(|source| io_error(directory, source))? {
            let entry = entry.map_err(|source| io_error(directory, source))?;
            let name = entry.file_name();
            if !is_recipe(Path::new(&name)) {
                continue;
            }
            let path = entry.path();
            if !fs::metadata(&path)
                .map_err(|source| io_error(&path, source))?
                .is_file()
            {
                continue;
            }
            if let Some(kind) = Kind::from_path(&path) {
                recipes.push(Recipe { path, kind });
            } else if unsupported.as_ref().is_none_or(|first| &path < first) {
                unsupported = Some(path);
            }
        }
        if recipes.is_empty()
            && let Some(path) = unsupported
        {
            return Err(RecipeError::Unsupported(path));
        }
        Ok(Self(recipes))
    }

    /// Whether there is no supported local recipe.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether discovery found a recipe for the given package format.
    #[must_use]
    pub fn supports(&self, kind: Kind) -> bool {
        self.0.iter().any(|recipe| recipe.kind == kind)
    }

    /// Whether choosing a recipe requires knowing the target's format.
    #[must_use]
    pub fn is_mixed(&self) -> bool {
        self.0
            .first()
            .is_some_and(|first| self.0.iter().any(|recipe| recipe.kind != first.kind))
    }

    /// Select a recipe within the configured family, preferring repository and package names.
    ///
    /// Use the flavor as `package` for a multibuild flavor. A configured family is
    /// required for mixed candidates; without it there is no format preference.
    ///
    /// # Errors
    ///
    /// Returns ambiguity or a mismatch with the configured family.
    pub fn select(
        self,
        package: &str,
        repository: &str,
        configured: Option<Kind>,
    ) -> Result<Option<Recipe>, RecipeError> {
        if self.is_mixed() && configured.is_none() {
            return Err(RecipeError::Ambiguous(recipe_names(&self.0)));
        }
        let mut recipes = self.0;
        if let Some(configured) = configured
            && !recipes.is_empty()
        {
            if !recipes.iter().any(|recipe| recipe.kind == configured) {
                return Err(RecipeError::FormatMismatch {
                    expected: configured.label(),
                    recipes: recipe_names(&recipes),
                });
            }
            recipes.retain(|recipe| recipe.kind == configured);
        }
        if recipes.len() > 1 {
            let suffix = recipes[0].kind.label();
            for name in [
                format!("{package}-{repository}{suffix}"),
                format!("{package}{suffix}"),
            ] {
                if let Some(index) = recipes
                    .iter()
                    .position(|recipe| recipe.path.file_name() == Some(OsStr::new(&name)))
                {
                    return Ok(Some(recipes.swap_remove(index)));
                }
            }
            if recipes[0].kind == Kind::Debian {
                let prefix = format!("{package}_");
                let mut matches = recipes.iter().enumerate().filter(|(_, recipe)| {
                    recipe
                        .path
                        .file_name()
                        .is_some_and(|name| name.as_encoded_bytes().starts_with(prefix.as_bytes()))
                });
                if let Some((index, _)) = matches.next()
                    && matches.next().is_none()
                {
                    return Ok(Some(recipes.swap_remove(index)));
                }
            }
            return Err(RecipeError::Ambiguous(recipe_names(&recipes)));
        }
        Ok(recipes.pop())
    }
}

fn recipe_names(recipes: &[Recipe]) -> String {
    let mut names = recipes
        .iter()
        .filter_map(|recipe| recipe.path.file_name())
        .map(|name| name.to_string_lossy())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.join(", ")
}

fn target_buildenv(
    path: &Path,
    repository: &str,
    arch: &str,
) -> Result<Option<PathBuf>, RecipeError> {
    if repository.contains(['/', '\\']) || arch.contains(['/', '\\']) {
        return Err(RecipeError::InvalidTarget);
    }
    let path = directory(path).join(format!("_buildenv.{repository}.{arch}"));
    Ok(optional_file(&path)?.then_some(path))
}

impl Recipe {
    /// Read the recipe as plain bytes or package it with its sidecars in a newc archive.
    ///
    /// Includes sibling `*.inc` and `_service` files, the target's `_buildenv`
    /// (falling back to the unqualified file), and present sources listed in a `.dsc`.
    ///
    /// # Errors
    ///
    /// Returns invalid recipe, filesystem, filename, and upload size errors.
    pub fn upload(&self, repository: &str, arch: &str) -> Result<Vec<u8>, RecipeError> {
        let path = self.path();
        let dir = directory(path);
        let mut body = Vec::new();
        if append_file(&mut body, path, MAX_UPLOAD)? == 0 {
            return Err(RecipeError::Empty(path.to_owned()));
        }
        let mut includes = sibling_includes(dir)?;
        if self.kind == Kind::Debian {
            debian_sources(path, &body, &mut includes)?;
        }
        let buildenv = match target_buildenv(path, repository, arch)? {
            Some(override_path) => Some(override_path),
            None => {
                let default = dir.join("_buildenv");
                optional_file(&default)?.then_some(default)
            }
        };
        let service_path = dir.join("_service");
        let service = optional_file(&service_path)?.then_some(service_path);
        let member_count =
            1 + includes.len() + usize::from(buildenv.is_some()) + usize::from(service.is_some());
        if member_count == 1 {
            return Ok(body);
        }
        if member_count > MAX_MEMBERS {
            return Err(RecipeError::TooManyMembers);
        }

        // Older OBS servers identify the recipe by its position, not its filename.
        let name = member_name(path)?;
        let size = body.len();
        let mut header = Vec::new();
        append_header(&mut header, name.as_str(), size);
        let padded = (header.len() + size).next_multiple_of(4);
        if padded + TRAILER_LEN > MAX_UPLOAD {
            return Err(RecipeError::TooLarge);
        }
        body.splice(..0, header);
        body.resize(padded, 0);
        for path in &includes {
            append_member(&mut body, member_name(path)?.as_str(), path)?;
        }
        if let Some(path) = buildenv {
            append_member(&mut body, "buildenv", &path)?;
        }
        if let Some(path) = service {
            append_member(&mut body, "_service", &path)?;
        }
        append_header(&mut body, TRAILER, 0);
        body.resize(body.len().next_multiple_of(BLOCK), 0);
        Ok(body)
    }
}

fn sibling_includes(dir: &Path) -> Result<BTreeSet<PathBuf>, RecipeError> {
    let mut includes = BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|source| io_error(dir, source))? {
        let entry = entry.map_err(|source| io_error(dir, source))?;
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if name.ends_with(b".inc") && !name.starts_with(b".") {
            let path = entry.path();
            if fs::metadata(&path)
                .map_err(|source| io_error(&path, source))?
                .is_file()
            {
                includes.insert(path);
                if includes.len() >= MAX_MEMBERS {
                    return Err(RecipeError::TooManyMembers);
                }
            }
        }
    }
    Ok(includes)
}

fn debian_sources(
    recipe: &Path,
    contents: &[u8],
    includes: &mut BTreeSet<PathBuf>,
) -> Result<(), RecipeError> {
    for name in debian_source_names(recipe, contents)? {
        let path = directory(recipe).join(name);
        // A recipe reference must not follow a symlink outside its directory.
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                includes.insert(path);
                if includes.len() >= MAX_MEMBERS {
                    return Err(RecipeError::TooManyMembers);
                }
            }
            Ok(_) => return Err(RecipeError::NotRegular(path)),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => return Err(io_error(&path, source)),
        }
    }
    Ok(())
}

/// List the validated source basenames declared in Debian checksum fields.
///
/// This does not inspect the filesystem, so callers can use a staged recipe's bytes.
///
/// # Errors
///
/// Returns an error if a checksum entry or its source basename is invalid.
pub fn debian_source_names(
    recipe: &Path,
    contents: &[u8],
) -> Result<BTreeSet<String>, RecipeError> {
    let mut names = BTreeSet::new();
    let mut checksum_section = false;
    for line in contents.split(|&byte| byte == b'\n') {
        if line.starts_with(b"-----BEGIN PGP SIGNATURE-----") {
            break;
        }
        let entry = if line.starts_with(b" ") || line.starts_with(b"\t") {
            line
        } else if let Some(colon) = line.iter().position(|&byte| byte == b':') {
            let (field, value) = line.split_at(colon);
            checksum_section = field.eq_ignore_ascii_case(b"Files")
                || [
                    b"Checksums-Sha1".as_slice(),
                    b"Checksums-Sha256",
                    b"Checksums-Sha512",
                ]
                .iter()
                .any(|name| field.eq_ignore_ascii_case(name));
            &value[1..]
        } else {
            checksum_section = false;
            continue;
        };
        if !checksum_section {
            continue;
        }
        let mut fields = entry
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let Some(checksum) = fields.next() else {
            continue;
        };
        let (Some(size), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(RecipeError::InvalidSourceEntry(recipe.to_owned()));
        };
        if !checksum.iter().all(u8::is_ascii_hexdigit) || !size.iter().all(u8::is_ascii_digit) {
            return Err(RecipeError::InvalidSourceEntry(recipe.to_owned()));
        }
        let name = str::from_utf8(name)
            .ok()
            .filter(|name| {
                !name.contains(':') && !matches!(*name, "deps" | "buildenv" | "_service" | TRAILER)
            })
            .and_then(valid_member_name)
            .ok_or_else(|| {
                RecipeError::InvalidName(String::from_utf8_lossy(name).into_owned().into())
            })?;
        if recipe.file_name() == Some(OsStr::new(name.as_str())) {
            return Err(RecipeError::InvalidName(recipe.to_owned()));
        }
        names.insert(name.into());
        if names.len() >= MAX_MEMBERS {
            return Err(RecipeError::TooManyMembers);
        }
    }
    Ok(names)
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn optional_file(path: &Path) -> Result<bool, RecipeError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(io_error(path, source)),
    }
}

fn io_error(path: &Path, source: io::Error) -> RecipeError {
    RecipeError::Io {
        path: path.to_owned(),
        source,
    }
}

fn member_name(path: &Path) -> Result<FileName, RecipeError> {
    path.file_name()
        .and_then(OsStr::to_str)
        .and_then(valid_member_name)
        .ok_or_else(|| RecipeError::InvalidName(path.to_owned()))
}

fn valid_member_name(name: &str) -> Option<FileName> {
    (name.len() <= MAX_BASENAME && !name.contains(['/', '\\']))
        .then(|| name.parse().ok())
        .flatten()
}

fn append_file(body: &mut Vec<u8>, path: &Path, limit: usize) -> Result<usize, RecipeError> {
    let metadata = fs::metadata(path).map_err(|source| io_error(path, source))?;
    if !metadata.is_file() {
        return Err(RecipeError::NotRegular(path.to_owned()));
    }
    if metadata.len() > limit as u64 {
        return Err(RecipeError::TooLarge);
    }
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let size = file
        .take(limit as u64 + 1)
        .read_to_end(body)
        .map_err(|source| io_error(path, source))?;
    if size > limit {
        return Err(RecipeError::TooLarge);
    }
    Ok(size)
}

fn append_member(body: &mut Vec<u8>, name: &str, path: &Path) -> Result<usize, RecipeError> {
    let start = body.len();
    // Both the limit and trailer length are four-byte aligned, leaving space for
    // data padding as well as the archive's final 512-byte block padding.
    let header_len = (HEADER_LEN + name.len() + 1).next_multiple_of(4);
    let limit = (MAX_UPLOAD - TRAILER_LEN)
        .checked_sub(start + header_len)
        .ok_or(RecipeError::TooLarge)?;
    append_header(body, name, 0);
    let size = append_file(body, path, limit)?;
    let size_at = start + FILE_SIZE_OFFSET;
    write!(&mut body[size_at..size_at + 8], "{size:08X}")
        .expect("bounded member size fits in an eight-character newc field");
    body.resize(body.len().next_multiple_of(4), 0);
    Ok(size)
}

fn append_header(body: &mut Vec<u8>, name: &str, size: usize) {
    // newc fields: inode, mode, uid, gid, nlink, mtime, filesize, device
    // major/minor, rdevice major/minor, namesize (including NUL), and check.
    let fields = [0, 0o100644, 0, 0, 0, 0, size, 0, 0, 0, 0, name.len() + 1, 0];
    body.extend_from_slice(MAGIC);
    for field in fields {
        write!(body, "{field:08X}").expect("writing to a vector cannot fail");
    }
    body.extend_from_slice(name.as_bytes());
    body.resize((body.len() + 1).next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpine_buildconfig_requires_explicit_repository_and_rejects_conflicts() {
        for config in [
            "Type: apk\nRepotype: apk",
            "Binarytype: apk\nRepotype: apk",
            "Preinstall: apk-tools\nRepotype: apk",
            "Preinstall: rpm !rpm apk-tools\n%ifarch x86_64\nRepotype: apk\n%endif",
        ] {
            assert_eq!(
                Kind::from_config("x86_64", config.as_bytes()).unwrap(),
                Kind::Alpine
            );
        }
        for (config, expected) in [
            ("Type: apk", "APK format requires explicit Repotype: apk"),
            (
                "Preinstall: apk-tools\nRepotype: apk\nRepotype:",
                "APK format requires explicit Repotype: apk",
            ),
            (
                "Type: apk\nBinarytype: rpm\nRepotype: apk",
                "conflicting Binarytype: \"rpm\" (expected \"apk\")",
            ),
            (
                "Type: apk\nRepotype: apk arch",
                "conflicting Repotype: \"arch\" (expected \"apk\")",
            ),
        ] {
            assert!(matches!(
                Kind::from_config("x86_64", config.as_bytes()),
                Err(RecipeError::InvalidConfig(reason)) if reason == expected
            ));
        }
    }

    #[test]
    fn alpine_selects_apkbuild_and_uploads_the_target_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let apkbuild = dir.path().join("APKBUILD");
        for (name, body) in [
            ("APKBUILD", "pkgname=patch\n"),
            ("patch.spec", "Name: patch\n"),
            ("settings.inc", "include Alpine settings"),
            ("_service", "<services/>"),
            ("_buildenv", "default configuration"),
            ("_buildenv.standard.x86_64", "target configuration"),
        ] {
            fs::write(dir.path().join(name), body).unwrap();
        }
        for recipes in [
            Recipes::explicit(apkbuild.clone()).unwrap(),
            Recipes::discover(dir.path()).unwrap(),
        ] {
            let recipe = recipes
                .select("patch", "standard", Some(Kind::Alpine))
                .unwrap()
                .unwrap();
            assert_eq!(recipe.path(), apkbuild);
            let upload = recipe.upload("standard", "x86_64").unwrap();
            for payload in [
                b"pkgname=patch\n".as_slice(),
                b"include Alpine settings",
                b"<services/>",
                b"target configuration",
            ] {
                assert!(
                    upload
                        .windows(payload.len())
                        .any(|window| window == payload)
                );
            }
            let default = b"default configuration";
            assert!(
                !upload
                    .windows(default.len())
                    .any(|window| window == default)
            );
        }
    }

    #[test]
    fn recipe_selection_prefers_precise_variants_and_reports_ambiguity() {
        let dir = tempfile::tempdir().expect("create checkout");
        let root = dir.path();
        for name in ["other.spec", "flavor.spec", "flavor-repo.spec", "pkg.dsc"] {
            fs::write(root.join(name), "contents").expect("write recipe");
        }
        for (repo, expected) in [("repo", "flavor-repo.spec"), ("elsewhere", "flavor.spec")] {
            assert_eq!(
                Recipes::discover(root)
                    .expect("scan recipes")
                    .select("flavor", repo, Some(Kind::Rpm))
                    .expect("select spec")
                    .expect("have a recipe")
                    .path(),
                root.join(expected)
            );
        }
        assert!(matches!(
            Recipes::discover(root).expect("scan recipes").select("pkg", "repo", Some(Kind::Rpm)),
            Err(RecipeError::Ambiguous(names)) if names == "flavor-repo.spec, flavor.spec, other.spec"
        ));
    }

    #[test]
    fn upload_rejects_archive_overhead_above_the_size_limit() {
        let dir = tempfile::tempdir().expect("create checkout");
        let spec = dir.path().join("pkg.spec");
        File::create(&spec)
            .expect("create sparse spec")
            .set_len(MAX_UPLOAD as u64)
            .expect("set sparse spec length");
        fs::write(dir.path().join("macros.inc"), "include").expect("write sidecar");
        let recipe = Recipes::explicit(spec)
            .expect("inspect recipe")
            .select("pkg", "repo", None)
            .expect("select recipe")
            .expect("have a recipe");
        assert!(matches!(
            recipe.upload("repo", "x86_64"),
            Err(RecipeError::TooLarge)
        ));
    }

    #[test]
    fn target_buildenv_prefers_only_the_matching_sidecar() {
        let dir = tempfile::tempdir().expect("create checkout");
        let spec = dir.path().join("pkg.spec");
        let buildenv = dir.path().join("_buildenv.repo.x86_64");
        fs::write(&buildenv, "selected").expect("write sidecar");
        assert_eq!(
            target_buildenv(&spec, "repo", "x86_64").expect("find override"),
            Some(buildenv)
        );
        assert_eq!(
            target_buildenv(&spec, "repo", "aarch64").expect("find override"),
            None
        );
    }
}
