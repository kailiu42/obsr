//! Canonical, format-specific destinations for artifacts linked into a snapshot.

use std::fmt;

use obsr_model::types::{Arch, Attempt, JobId, MultibuildName};

use crate::{
    StoreError,
    layout::{PACKAGE_SUCCESS_JOB, PACKAGE_SUCCESS_TRANSFER},
    path::{PUBLISHED, valid_component},
};

const MAX_YOCTO_RELATIVE_BYTES: usize = 1024;
const MAX_YOCTO_RELATIVE_COMPONENTS: usize = 32;

/// The format used to lay out a repository's published artifacts.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PublishedFormat {
    /// RPM packages with rpm-md metadata.
    RpmMd,
    /// Debian packages with APT metadata.
    Debian,
    /// Arch packages with pacman metadata.
    Arch,
    /// Alpine packages with apk metadata.
    Apk,
    /// Yocto deployment artifacts and native package feeds.
    Yocto,
}

impl PublishedFormat {
    /// Identifies a debug package by its package name, not its filename.
    #[must_use]
    pub fn is_debug_package(self, name: &str) -> bool {
        match self {
            Self::RpmMd => name.ends_with("-debuginfo") || name.ends_with("-debugsource"),
            Self::Debian => name.ends_with("-dbgsym"),
            Self::Arch => name.ends_with("-debug"),
            Self::Apk => name.ends_with("-dbg"),
            Self::Yocto => false,
        }
    }
}

/// The role of a file within a published artifact group.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PublishedKind {
    /// An installable package.
    Package,
    /// A source or debug payload subject to source access controls.
    SourceOrDebug,
    /// A detached signature accompanying a package or index.
    Signature,
    /// A Yocto deployment or feed metadata file without a package role.
    YoctoArtifact,
}

/// An artifact or metadata file's canonical path relative to the served tree.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PublishedPath {
    path: String,
    slash: usize,
    build_start: Option<usize>,
    format: PublishedFormat,
    kind: PublishedKind,
    build_filename: Option<String>,
}

impl PublishedPath {
    /// Directory shared by Arch packages and pacman indexes, including empty repositories.
    ///
    /// # Errors
    ///
    /// Rejects names outside the published artifact directory allowlist.
    pub fn pacman_directory(arch: &Arch) -> Result<&str, StoreError> {
        let name = match arch.as_str() {
            "i586" => "i686",
            name => name,
        };
        artifact_directory(PublishedFormat::Arch, name)
            .then_some(name)
            .ok_or(StoreError::InvalidPath)
    }

    /// Directory shared by Alpine packages and APK indexes.
    ///
    /// # Errors
    ///
    /// Rejects names outside the published artifact directory allowlist.
    pub fn apk_directory(arch: &Arch) -> Result<&str, StoreError> {
        let name = match arch.as_str() {
            "i586" => "x86",
            name => name,
        };
        artifact_directory(PublishedFormat::Apk, name)
            .then_some(name)
            .ok_or(StoreError::InvalidPath)
    }

    /// Identifies package artifacts eligible for this format without choosing a destination.
    ///
    /// Eligibility is lexical, not proof that the payload, accompanying signature
    /// or source references have been authenticated.
    #[must_use]
    pub fn classify(format: PublishedFormat, filename: &str) -> Option<PublishedKind> {
        use PublishedKind::{Package, Signature, SourceOrDebug};

        if !safe_artifact_basename(filename) {
            return None;
        }
        match format {
            PublishedFormat::RpmMd => {
                let stem = filename.strip_suffix(".rpm")?;
                Some(
                    if stem.ends_with(".src")
                        || stem.ends_with(".nosrc")
                        || stem.contains("-debuginfo-")
                        || stem.contains("-debugsource-")
                    {
                        SourceOrDebug
                    } else {
                        Package
                    },
                )
            }
            PublishedFormat::Debian => debian_binary_parts(filename)
                .map(|(stem, suffix)| debian_binary_kind(stem, suffix))
                .or_else(|| debian_source(filename).then_some(SourceOrDebug)),
            PublishedFormat::Arch => {
                if let Some(archive) = filename.strip_suffix(".sig") {
                    arch_stem(archive).map(|_| Signature)
                } else {
                    let stem = arch_stem(filename)?;
                    Some(if format.is_debug_package(package_name(stem, 3)) {
                        SourceOrDebug
                    } else {
                        Package
                    })
                }
            }
            PublishedFormat::Apk => {
                let stem = filename.strip_suffix(".apk")?;
                Some(if format.is_debug_package(package_name(stem, 2)) {
                    SourceOrDebug
                } else {
                    Package
                })
            }
            PublishedFormat::Yocto => None,
        }
    }

    /// Constructs the artifact destination from its basename and build architecture.
    ///
    /// RPM and Debian binaries use the architecture in their basename. Arch
    /// and Alpine use the build architecture, including their i586 aliases.
    ///
    /// # Errors
    ///
    /// Fails if the artifact or target architecture is not allowed in this tree.
    pub fn artifact(
        format: PublishedFormat,
        filename: &str,
        arch: &Arch,
    ) -> Result<Self, StoreError> {
        let kind = Self::classify(format, filename).ok_or(StoreError::InvalidPath)?;
        let directory = match format {
            PublishedFormat::RpmMd => filename
                .strip_suffix(".rpm")
                .and_then(|stem| stem.rsplit_once('.'))
                .filter(|(name, _)| !name.is_empty())
                .map(|(_, arch)| arch),
            PublishedFormat::Debian if debian_source(filename) => Some("src"),
            PublishedFormat::Debian => debian_binary_parts(filename)
                .map(|(stem, _)| stem)
                .and_then(|stem| stem.rsplit_once('_'))
                .and_then(|(prefix, arch)| {
                    let (name, version) = prefix.split_once('_')?;
                    (!name.is_empty() && !version.is_empty()).then_some(arch)
                })
                .filter(|arch| *arch != "src"),
            PublishedFormat::Arch => Some(Self::pacman_directory(arch)?),
            PublishedFormat::Apk => Some(Self::apk_directory(arch)?),
            PublishedFormat::Yocto => None,
        }
        .filter(|arch| artifact_directory(format, arch))
        .ok_or(StoreError::InvalidPath)?;
        Ok(Self {
            path: format!("{directory}/{filename}"),
            slash: directory.len(),
            build_start: Some(directory.len() + 1),
            format,
            kind,
            build_filename: None,
        })
    }

    /// Returns whether a unit name is reserved for Yocto metadata or feeds.
    #[must_use]
    pub fn yocto_unit_reserved(unit: &MultibuildName) -> bool {
        let unit = unit.as_str();
        matches!(unit, "feed" | "build-manifest.json") || unit.starts_with("sha256sums")
    }

    /// Constructs `<arch>/<unit>/<DEPLOY_DIR-relative file>` without flattening directories.
    ///
    /// # Errors
    ///
    /// Fails for reserved names, noncanonical path segments, or deployment paths
    /// exceeding 1024 bytes or 32 components.
    pub fn yocto(arch: &Arch, unit: &MultibuildName, relative: &str) -> Result<Self, StoreError> {
        Self::yocto_path(arch, unit, relative, None)
    }

    /// Constructs `<arch>/feed/<package_arch>/<relative>` for a native Yocto feed.
    ///
    /// Only flat RPM and IPK packages, opkg indexes and signatures, and metadata
    /// beneath `repodata/` are allowed. A feed path does not imply a build location.
    ///
    /// # Errors
    ///
    /// Rejects unsafe architectures, unrecognized files, and noncanonical or
    /// oversized relative paths.
    pub fn yocto_feed(arch: &Arch, package_arch: &str, relative: &str) -> Result<Self, StoreError> {
        let arch = arch.as_str();
        if !valid_yocto_arch(arch)
            || !valid_component(package_arch)
            || !package_arch
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !package_arch.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
            })
            || !valid_yocto_relative(relative)
            || relative
                .split('/')
                .any(|component| component.starts_with('.'))
        {
            return Err(StoreError::InvalidPath);
        }
        let kind = match relative.split_once('/') {
            Some(("repodata", "repomd.xml.asc")) => PublishedKind::Signature,
            Some(("repodata", _)) => PublishedKind::YoctoArtifact,
            Some(_) => return Err(StoreError::InvalidPath),
            None => match relative {
                "Packages" | "Packages.gz" => PublishedKind::YoctoArtifact,
                "Packages.sig" => PublishedKind::Signature,
                _ if relative.ends_with(".rpm") || relative.ends_with(".ipk") => {
                    PublishedKind::Package
                }
                _ => return Err(StoreError::InvalidPath),
            },
        };
        let path = format!("{arch}/feed/{package_arch}/{relative}");
        let slash = path.len() - relative.rsplit('/').next().unwrap_or(relative).len() - 1;
        Ok(Self {
            path,
            slash,
            build_start: None,
            format: PublishedFormat::Yocto,
            kind,
            build_filename: None,
        })
    }

    /// Constructs an attempt-specific destination for a retained Yocto artifact.
    ///
    /// The `=stale` namespace cannot be populated by a deployment path.
    ///
    /// # Errors
    ///
    /// Rejects unsafe components and invalid job or attempt IDs.
    pub fn yocto_retained(
        arch: &Arch,
        unit: &MultibuildName,
        job: JobId,
        attempt: Attempt,
        relative: &str,
    ) -> Result<Self, StoreError> {
        if job.get() <= 0 || attempt.get() == 0 {
            return Err(StoreError::InvalidPath);
        }
        Self::yocto_path(arch, unit, relative, Some((job, attempt)))
    }

    fn yocto_path(
        arch: &Arch,
        unit: &MultibuildName,
        relative: &str,
        retained: Option<(JobId, Attempt)>,
    ) -> Result<Self, StoreError> {
        let arch = arch.as_str();
        if !valid_yocto_arch(arch)
            || !valid_component(unit.as_str())
            || Self::yocto_unit_reserved(unit)
            || !valid_yocto_relative(relative)
        {
            return Err(StoreError::InvalidPath);
        }
        let path = match retained {
            Some((job, attempt)) => format!("{arch}/{unit}/=stale/{job}-{attempt}/{relative}"),
            None => format!("{arch}/{unit}/{relative}"),
        };
        let build_start = path.len() - relative.len();
        let slash = relative
            .rfind('/')
            .map_or(build_start - 1, |index| build_start + index);
        Ok(Self {
            path,
            slash,
            build_start: Some(build_start),
            format: PublishedFormat::Yocto,
            kind: PublishedKind::YoctoArtifact,
            build_filename: None,
        })
    }

    /// Constructs a Debian binary destination while retaining its original build basename.
    ///
    /// The canonical basename determines the destination architecture; `arch` is the
    /// OBS build architecture.
    ///
    /// # Errors
    ///
    /// Fails for unsafe basenames, mismatched binary suffixes, an invalid canonical
    /// destination, or a remap that would make a debug artifact an ordinary package.
    pub fn debian_binary(original: &str, canonical: &str, arch: &Arch) -> Result<Self, StoreError> {
        let (stem, suffix) = debian_build_binary_parts(original).ok_or(StoreError::InvalidPath)?;
        if debian_binary_parts(canonical).map(|(_, suffix)| suffix) != Some(suffix) {
            return Err(StoreError::InvalidPath);
        }
        let mut path = Self::artifact(PublishedFormat::Debian, canonical, arch)?;
        if path.kind == PublishedKind::Package
            && debian_binary_kind(stem, suffix) == PublishedKind::SourceOrDebug
        {
            return Err(StoreError::InvalidPath);
        }
        path.build_filename = (original != canonical).then(|| original.to_owned());
        Ok(path)
    }

    /// Returns the canonical relative path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Returns the canonical basename in the published tree.
    #[must_use]
    pub fn filename(&self) -> &str {
        &self.path[self.slash + 1..]
    }

    pub(super) fn build_location(&self) -> Result<(Option<&str>, &str), StoreError> {
        let start = self.build_start.ok_or(StoreError::InvalidPath)?;
        let parent = (start < self.slash).then(|| &self.path[start..self.slash]);
        let name = self
            .build_filename
            .as_deref()
            .unwrap_or_else(|| self.filename());
        Ok((parent, name))
    }

    /// Returns the format that permits this destination.
    #[must_use]
    pub fn format(&self) -> PublishedFormat {
        self.format
    }

    /// Returns the artifact's classified role.
    #[must_use]
    pub fn kind(&self) -> PublishedKind {
        self.kind
    }

    pub(super) fn directory(&self) -> &str {
        &self.path[..self.slash]
    }
}

impl fmt::Display for PublishedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn valid_yocto_arch(arch: &str) -> bool {
    valid_component(arch) && arch != PUBLISHED && !arch.chars().any(char::is_control)
}

pub(super) fn yocto_build_location(relative: &str) -> Result<(Option<&str>, &str), StoreError> {
    if !valid_yocto_relative(relative) {
        return Err(StoreError::InvalidPath);
    }
    Ok(relative
        .rsplit_once('/')
        .map_or((None, relative), |(parent, name)| (Some(parent), name)))
}

fn valid_yocto_relative(path: &str) -> bool {
    if path.len() > MAX_YOCTO_RELATIVE_BYTES
        || matches!(
            path.split('/').next(),
            Some("meta" | "logfile" | ".job" | PACKAGE_SUCCESS_JOB | PACKAGE_SUCCESS_TRANSFER)
        )
    {
        return false;
    }
    // Match the result-name alphabet accepted by the import protocol.
    path.split('/').enumerate().all(|(index, component)| {
        index < MAX_YOCTO_RELATIVE_COMPONENTS
            && valid_component(component)
            && component.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'+' | b'~' | b'@' | b':' | b'-')
            })
    })
}

fn safe_artifact_basename(filename: &str) -> bool {
    valid_component(filename)
        && !filename.starts_with('.')
        && !filename.contains('\\')
        && !filename.bytes().any(|byte| byte.is_ascii_control())
}

pub(super) fn debian_build_binary_parts(filename: &str) -> Option<(&str, &str)> {
    debian_binary_parts(filename).filter(|_| safe_artifact_basename(filename))
}

fn debian_binary_parts(filename: &str) -> Option<(&str, &str)> {
    let (stem, suffix) = filename.rsplit_once('.')?;
    matches!(suffix, "deb" | "ddeb").then_some((stem, suffix))
}

fn debian_binary_kind(stem: &str, suffix: &str) -> PublishedKind {
    let name = stem.split_once('_').map_or(stem, |(name, _)| name);
    if suffix == "ddeb" || PublishedFormat::Debian.is_debug_package(name) {
        PublishedKind::SourceOrDebug
    } else {
        PublishedKind::Package
    }
}

fn artifact_directory(format: PublishedFormat, arch: &str) -> bool {
    valid_component(arch)
        && arch != "repodata"
        && arch.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && arch.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'_'
                || (format == PublishedFormat::Debian && b == b'-')
        })
}

fn arch_stem(filename: &str) -> Option<&str> {
    [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"]
        .into_iter()
        .find_map(|suffix| filename.strip_suffix(suffix))
        .filter(|stem| !stem.is_empty())
}

fn debian_source(filename: &str) -> bool {
    [
        ".dsc",
        ".diff.gz",
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.lzma",
        ".tar.zst",
    ]
    .into_iter()
    .any(|suffix| filename.ends_with(suffix))
        || debian_upstream_signature(filename)
}

fn debian_upstream_signature(filename: &str) -> bool {
    // Mirror the Worker allowlist: only detached signatures of upstream tarballs.
    [
        ".tar.gz.asc",
        ".tar.bz2.asc",
        ".tar.lzma.asc",
        ".tar.xz.asc",
    ]
    .into_iter()
    .filter_map(|suffix| filename.strip_suffix(suffix))
    .filter_map(|stem| stem.rsplit_once(".orig"))
    .any(|(package, component)| {
        !package.is_empty()
            && (component.is_empty() || component.len() > 1 && component.starts_with('-'))
    })
}

fn package_name(stem: &str, suffix_fields: usize) -> &str {
    stem.rsplitn(suffix_fields + 1, '-')
        .nth(suffix_fields)
        .unwrap_or(stem)
}
