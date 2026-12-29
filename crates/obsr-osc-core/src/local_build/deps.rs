//! OBS build dependency resolution and integrity checks.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use md5::{Digest as _, Md5};
use obsr_model::types::{Arch, FileName, Md5 as HeaderMd5, MultibuildName, ProjectName, RepoName};
use obsr_model::xml::buildinfo::BuildDependency;
use obsr_model::xml::{self, BinaryList, BuildInfo};
use quick_xml::Reader;
use quick_xml::events::Event;
use sha2::Sha256;
use thiserror::Error;

use super::{
    cpio,
    package::{self, Metadata},
    recipe::Kind,
};
use crate::api::ApiError;
use crate::remote::Remote;
use crate::remote::build::{LogTarget, validate_binary_name};

/// A failed attempt to resolve or materialize the inputs of a local build.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DependencyError {
    /// The response cannot be interpreted as buildinfo.
    #[error("invalid buildinfo: {0}")]
    Invalid(String),
    /// Dependency resolution failed on the server.
    #[error("buildinfo reports an error: {0}")]
    BuildInfo(String),
    /// A cache directory or staged download could not be accessed.
    #[error("accessing dependency cache: {0}")]
    Cache(#[from] io::Error),
    /// A binary could not be fetched from its source repository.
    #[error("downloading {dependency}: {source}")]
    Download {
        /// Source coordinates and filename.
        dependency: String,
        /// Request failure.
        source: ApiError,
    },
    /// The binary could not be read or did not pass verification.
    #[error("checking {dependency}: {source}")]
    Verification {
        /// Source coordinates and filename.
        dependency: String,
        /// Integrity or signature verification failure.
        source: io::Error,
    },
    /// One or more dependencies could not be used from the cache.
    #[error("--offline cannot use these cached build dependencies:\n{0}")]
    Offline(String),
    /// A blocking verification task failed to complete.
    #[error("dependency verification task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Options for staging the dependencies of a local build.
#[derive(Debug)]
pub struct DependencyOptions<'a> {
    /// API used to fetch packages; `None` requires every package to be cached.
    pub remote: Option<&'a Remote<'a>>,
    /// API URL used to isolate cached dependencies from other servers.
    pub api_url: &'a str,
    /// Root of the package cache.
    pub cache_dir: &'a Path,
    /// Requested repository architecture, used when no `repoarch` is specified.
    pub build_arch: &'a str,
    /// Require a package signature trusted by the local RPM keyring.
    pub verify_signatures: bool,
}

/// Resolved inputs provided by the buildinfo endpoint.
#[derive(Debug)]
pub struct BuildDependencies(BuildInfo);

/// Packages materialized in the order selected by buildinfo.
#[derive(Debug)]
pub struct PreparedDependencies<'a>(Vec<PreparedDependency<'a>>);

/// A checked local file and its public buildinfo provenance.
#[derive(Debug)]
#[non_exhaustive]
pub struct PreparedDependency<'a> {
    /// Normalized name used by the build recipe.
    pub name: &'a str,
    /// Repository coordinates used to resolve this file.
    pub source: LogTarget<'a>,
    /// Original selection record, including installation flags.
    pub selection: &'a BuildDependency,
    /// Absolute cache path. This is not an immutable content snapshot.
    pub path: PathBuf,
    /// Signature check performed in addition to format-specific integrity checks.
    pub rpm_signature: RpmSignature,
}

/// The RPM signature verification result for a materialized dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpmSignature {
    /// Verified against the local RPM keyring.
    Verified,
    /// Not checked because signature verification was disabled.
    Skipped,
    /// The file is not an RPM.
    NotApplicable,
}

impl PreparedDependency<'_> {
    /// Check the staged copy of an RPM under the original selection and trust mode.
    /// Returns the architecture read from the verified RPM header.
    ///
    /// # Errors
    ///
    /// Returns an error for non-RPM records or when the copy fails verification.
    pub fn verify_copy(&self, path: &Path) -> io::Result<String> {
        let signatures = match self.rpm_signature {
            RpmSignature::Verified => true,
            RpmSignature::Skipped => false,
            RpmSignature::NotApplicable => return Err(corrupt("dependency is not an RPM")),
        };
        let filename = cached_filename(path)?;
        if filename != cached_filename(&self.path)?
            || self
                .selection
                .binary
                .as_ref()
                .is_some_and(|binary| binary.as_str() != filename)
        {
            return Err(corrupt(
                "staged RPM filename does not match buildinfo selection",
            ));
        }
        if !path.symlink_metadata()?.is_file() {
            return Err(corrupt("staged RPM is not a regular file"));
        }
        let mut reader = BufReader::new(File::open(path)?);
        let (has_payload_md5, main_start, main) = rpm_checksum(
            &mut reader,
            self.selection
                .hdrmd5
                .as_ref()
                .map(|md5| hex_md5(md5.as_str())),
        )?;
        let arch = verify_rpm_identity(&mut reader, main_start, &main, self.selection, filename)?;
        if signatures || !has_payload_md5 {
            verify_rpm(path, signatures, !has_payload_md5)?;
        }
        Ok(arch)
    }

    /// Check a staged archive against the selected full-file digest and buildinfo.
    ///
    /// Pass the SHA-256 digest computed while copying the file into private staging.
    /// Returns the checked package architecture (APK filenames do not encode it).
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not match its cache digest or selection.
    pub fn verify_archived_copy(
        &self,
        kind: Kind,
        path: &Path,
        build_arch: &str,
        sha256: &[u8; 32],
    ) -> io::Result<String> {
        let package = Package::new(self.selection, self.source.arch, build_arch, kind)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let expected = self
            .path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .ok_or_else(|| corrupt("missing cached package digest"))?;
        if hex(sha256) != expected {
            return Err(corrupt("staged package SHA-256 mismatch"));
        }
        let metadata = package::inspect(path, kind)?;
        package.verify_metadata(kind, &metadata)?;
        let name = cached_filename(path)?;
        if name != cached_filename(&self.path)? {
            return Err(corrupt(
                "staged package filename does not match the cache selection",
            ));
        }
        package.verify_filename(kind, &metadata, name)?;
        Ok(metadata.arch)
    }
}

impl<'a> PreparedDependencies<'a> {
    /// Return the ordered dependencies, excluding extra source inputs.
    #[must_use]
    pub fn packages(&self) -> &[PreparedDependency<'a>] {
        &self.0
    }
}

impl BuildDependencies {
    /// Read the buildinfo response without treating a successful HTTP status as a solved build.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid buildinfo or an embedded resolution error.
    pub fn parse(bytes: &[u8]) -> Result<Self, DependencyError> {
        let text = str::from_utf8(bytes).map_err(invalid)?;
        let mut reader = Reader::from_str(text);
        reader.config_mut().trim_text(true);
        loop {
            match reader.read_event().map_err(invalid)? {
                Event::Start(tag) | Event::Empty(tag) if tag.name().as_ref() == "buildinfo" => {
                    break;
                }
                Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
                Event::Text(text) if text.is_empty() => {}
                _ => return Err(invalid("expected a <buildinfo> document")),
            }
        }
        let info: BuildInfo = xml::from_str(text).map_err(invalid)?;
        if let Some(error) = info.error {
            return Err(DependencyError::BuildInfo(error));
        }
        Ok(Self(info))
    }

    /// The build architecture reported by the scheduler, if present.
    #[must_use]
    pub fn build_arch(&self) -> Option<&str> {
        self.0
            .arch
            .as_ref()
            .or(self.0.legacy_arch.as_ref())
            .map(Arch::as_str)
    }

    /// Public metadata as returned by the resolver, not an internal job assignment.
    #[must_use]
    pub const fn info(&self) -> &BuildInfo {
        &self.0
    }

    /// Verify or fetch dependencies, returning them in buildinfo order.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete dependency records or unusable packages. Offline mode
    /// reports every missing or unusable package without contacting the API or changing the cache.
    pub async fn prepare<'a>(
        &'a self,
        options: DependencyOptions<'a>,
        kind: Kind,
    ) -> Result<PreparedDependencies<'a>, DependencyError> {
        let arch = options.build_arch;
        Arch::try_from(arch).map_err(invalid)?;
        let cache = std::path::absolute(options.cache_dir)?.join(api_cache_key(options.api_url));
        let reported_arch = self.build_arch().unwrap_or(arch);
        let packages = self
            .0
            .build_dependencies
            .iter()
            .filter(|dep| dep.repoarch.as_ref().map(Arch::as_str) != Some("src"))
            .map(|dep| {
                let cross_arch = if dep.sysroot == Some(true) {
                    None
                } else {
                    self.0.crossarch.as_ref().map(Arch::as_str)
                };
                Package::new(
                    dep,
                    cross_arch.unwrap_or(arch),
                    cross_arch.unwrap_or(reported_arch),
                    kind,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let cache = match kind {
            Kind::Rpm => cache.join("binaries"),
            Kind::Debian => cache.join("package-binaries").join("deb"),
            Kind::Arch => cache.join("package-binaries").join("arch"),
            Kind::Alpine => cache.join("package-binaries").join("apk"),
        };
        if kind != Kind::Rpm {
            let paths = prepare_archives(&packages, &cache, kind, options.remote).await?;
            return Ok(PreparedDependencies(
                packages
                    .into_iter()
                    .zip(paths)
                    .map(|(package, path)| package.prepared(path, RpmSignature::NotApplicable))
                    .collect(),
            ));
        }

        let mut missing = String::new();
        let mut prepared = Vec::with_capacity(packages.len());
        for package in packages {
            let path = package.cache_path(&cache);
            let path = match package.cached(path, options.verify_signatures).await? {
                (path, Ok(())) => path,
                (path, Err(error)) => match options.remote {
                    Some(remote) if cache_miss(&error) => {
                        package
                            .download(remote, &path, options.verify_signatures)
                            .await?;
                        path
                    }
                    Some(_) => return Err(package.verification_error(error)),
                    None => {
                        writeln!(missing, "  {}: {error}", package.location())
                            .expect("writing to String cannot fail");
                        continue;
                    }
                },
            };
            let signature = match (package.is_rpm, options.verify_signatures) {
                (false, _) => RpmSignature::NotApplicable,
                (true, true) => RpmSignature::Verified,
                (true, false) => RpmSignature::Skipped,
            };
            prepared.push(package.prepared(path, signature));
        }
        if !missing.is_empty() {
            missing.pop();
            return Err(DependencyError::Offline(missing));
        }
        Ok(PreparedDependencies(prepared))
    }
}

/// Derive a filesystem component that distinguishes caches for separate API URLs.
#[must_use]
pub fn api_cache_key(api_url: &str) -> String {
    hex(&Sha256::digest(api_url.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

fn invalid(reason: impl std::fmt::Display) -> DependencyError {
    DependencyError::Invalid(reason.to_string())
}

struct Package<'a> {
    dep: &'a BuildDependency,
    name: &'a str,
    target: LogTarget<'a>,
    filename: Option<Cow<'a, str>>,
    build_arch: &'a str,
    is_rpm: bool,
    checksum: Option<[u8; 16]>,
}

impl<'a> Package<'a> {
    fn new(
        dep: &'a BuildDependency,
        repo_arch: &'a str,
        build_arch: &'a str,
        kind: Kind,
    ) -> Result<Self, DependencyError> {
        let name = match kind {
            Kind::Rpm => dep
                .name
                .as_deref()
                .or_else(|| dep.binary.as_ref().map(FileName::as_str)),
            _ => dep.name.as_deref(),
        }
        .ok_or_else(|| invalid("build dependency has no name"))?;
        if name.starts_with("container:") {
            return Err(invalid(format_args!(
                "unsupported container dependency {name}"
            )));
        }
        if name.is_empty()
            || name.starts_with(['.', '-'])
            || name.starts_with("__sysroot__")
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || b"._+-".contains(&byte)
                    || (kind == Kind::Arch && byte == b'@')
            })
        {
            return Err(invalid(format_args!(
                "invalid build dependency name {name:?}"
            )));
        }
        let (project, repository) = dep
            .project
            .as_ref()
            .map(ProjectName::as_str)
            .zip(dep.repository.as_ref().map(RepoName::as_str))
            .ok_or_else(|| {
                invalid(format_args!(
                    "dependency {name} has no source project or repository"
                ))
            })?;
        if repository.contains('\\') {
            return Err(invalid(format_args!(
                "dependency {name} has an invalid source repository"
            )));
        }
        let target = LogTarget {
            project,
            repository,
            arch: dep.repoarch.as_ref().map_or(repo_arch, Arch::as_str),
            package: dep
                .package
                .as_ref()
                .map_or("_repository", MultibuildName::as_str),
        };
        let filename = if let Some(filename) = &dep.binary {
            validate_binary_name(filename.as_str()).map_err(invalid)?;
            Some(Cow::Borrowed(filename.as_str()))
        } else if kind == Kind::Rpm {
            let version = dep
                .version
                .as_deref()
                .filter(|version| !version.is_empty())
                .ok_or_else(|| {
                    invalid(format_args!(
                        "dependency {name} has no binary filename or version"
                    ))
                })?;
            let release = dep
                .release
                .as_deref()
                .filter(|release| !release.is_empty())
                .unwrap_or("0");
            let arch = dep.arch.as_ref().map_or(build_arch, Arch::as_str);
            let filename = FileName::try_from(format!("{name}-{version}-{release}.{arch}.rpm"))
                .map_err(invalid)?;
            validate_binary_name(filename.as_str()).map_err(invalid)?;
            Some(Cow::Owned(filename.into()))
        } else {
            None
        };
        let checksum = dep.hdrmd5.as_ref().map(|digest| hex_md5(digest.as_str()));
        let is_rpm = filename
            .as_deref()
            .is_some_and(|name| name.ends_with(".rpm"));
        if kind == Kind::Rpm {
            if let Some(filename) = filename.as_deref().filter(|_| !is_rpm) {
                if !matches!(filename, "updateinfo.xml" | "_modulemd.yaml") {
                    return Err(invalid(format_args!(
                        "unsupported build dependency {filename}"
                    )));
                }
                if checksum.is_none() {
                    return Err(invalid(format_args!(
                        "dependency {filename} has no checksum"
                    )));
                }
            }
        } else {
            if dep.version.as_deref().is_none_or(str::is_empty) {
                return Err(invalid(format_args!("dependency {name} has no version")));
            }
            if dep.epoch.as_deref().is_some_and(|epoch| {
                epoch.is_empty() || !epoch.bytes().all(|byte| byte.is_ascii_digit())
            }) {
                return Err(invalid(format_args!(
                    "dependency {name} has an invalid epoch"
                )));
            }
            if filename.as_deref().is_some_and(|filename| {
                package::suffix(kind, filename).is_none() || filename.len() > cpio::MAX_FILENAME
            }) {
                return Err(invalid(format_args!(
                    "dependency {name} has an invalid filename for {kind:?}"
                )));
            }
            if checksum.is_none() {
                return Err(invalid(format_args!("dependency {name} has no hdrmd5")));
            }
        }
        Ok(Self {
            dep,
            name,
            target,
            filename,
            build_arch,
            is_rpm,
            checksum,
        })
    }

    fn requested_filename(&self) -> &str {
        // The flat repository resolves package names, whereas a source package
        // publishes its binaries by exact filename.
        if self.target.package == "_repository" && self.dep.binary.is_none() {
            self.name
        } else {
            self.filename.as_deref().unwrap_or(self.name)
        }
    }

    fn location(&self) -> String {
        let target = self.target;
        format!(
            "{}/{}/{}/{}/{}",
            target.project,
            target.repository,
            target.arch,
            target.package,
            self.requested_filename()
        )
    }

    fn cache_path(&self, cache: &Path) -> PathBuf {
        let mut identity = Sha256::new();
        for field in [
            self.name,
            self.dep.epoch.as_deref().unwrap_or_default(),
            self.dep.version.as_deref().unwrap_or_default(),
            self.dep.release.as_deref().unwrap_or_default(),
            self.dep.arch.as_ref().map_or("", Arch::as_str),
            self.dep.hdrmd5.as_ref().map_or("", HeaderMd5::as_str),
        ] {
            identity.update(field.as_bytes());
            identity.update([0]);
        }
        self.source_cache_dir(cache)
            .join(hex(&identity.finalize()))
            .join(self.rpm_filename())
    }

    fn rpm_filename(&self) -> &str {
        self.filename
            .as_deref()
            .expect("RPM dependencies always have a filename")
    }

    fn source_cache_dir(&self, cache: &Path) -> PathBuf {
        cache
            .join(self.target.project)
            .join(self.target.repository)
            .join(self.target.arch)
            .join(self.target.package)
    }

    fn archive_cache_dir(&self, cache: &Path, kind: Kind) -> PathBuf {
        let mut identity = Sha256::new();
        let fallback = if self.dep.arch.is_none() {
            package_arch(kind, self.build_arch)
        } else {
            ""
        };
        for field in [
            self.name,
            effective_epoch(self.dep.epoch.as_deref()),
            self.dep.version.as_deref().unwrap_or_default(),
            self.dep.release.as_deref().unwrap_or_default(),
            self.dep.arch.as_ref().map_or("", Arch::as_str),
            fallback,
            self.dep.hdrmd5.as_ref().map_or("", HeaderMd5::as_str),
            self.filename.as_deref().unwrap_or_default(),
        ] {
            // Length prefixes also distinguish untrusted XML values containing delimiters.
            identity.update((field.len() as u64).to_le_bytes());
            identity.update(field.as_bytes());
        }
        self.source_cache_dir(cache).join(hex(&identity.finalize()))
    }

    fn matches_arch(&self, kind: Kind, actual: &str) -> bool {
        if let Some(arch) = &self.dep.arch {
            return package_arch(kind, arch.as_str()) == actual;
        }
        actual == package_arch(kind, self.build_arch)
            || matches!(
                (kind, actual),
                (Kind::Debian, "all") | (Kind::Arch, "any") | (Kind::Alpine, "noarch")
            )
    }

    fn verify_metadata(&self, kind: Kind, metadata: &Metadata) -> io::Result<()> {
        if metadata.name != self.name
            || self.dep.version.as_deref() != Some(metadata.version.as_str())
            || self.dep.release.as_deref() != metadata.release.as_deref()
            || effective_epoch(self.dep.epoch.as_deref())
                != effective_epoch(metadata.epoch.as_deref())
            || !self.matches_arch(kind, &metadata.arch)
        {
            return Err(corrupt(
                "package metadata does not match buildinfo identity",
            ));
        }
        if Some(metadata.hdrmd5) != self.checksum {
            return Err(corrupt("hdrmd5 mismatch"));
        }
        Ok(())
    }

    fn verify_filename(&self, kind: Kind, metadata: &Metadata, filename: &str) -> io::Result<()> {
        if self
            .filename
            .as_deref()
            .is_some_and(|expected| filename != expected)
        {
            return Err(corrupt("package filename does not match buildinfo binary"));
        }
        if (self.filename.is_none() || kind == Kind::Alpine)
            && !metadata.matches_filename(kind, filename)
        {
            return Err(corrupt("package filename does not match package metadata"));
        }
        Ok(())
    }

    fn listed_filename<'b>(
        &self,
        kind: Kind,
        listing: &'b BinaryList,
    ) -> Result<&'b str, DependencyError> {
        let mut matches = listing
            .binaries
            .iter()
            .map(|binary| binary.filename.as_str())
            .filter(|filename| self.matches_listed_filename(kind, filename));
        let Some(filename) = matches.next() else {
            return Err(self.verification_error(corrupt(
                "no binary in the package listing matches buildinfo",
            )));
        };
        if matches.next().is_some() {
            return Err(self.verification_error(corrupt("ambiguous binary in the package listing")));
        }
        validate_binary_name(filename).map_err(invalid)?;
        if filename.len() > cpio::MAX_FILENAME {
            return Err(self.verification_error(corrupt("listed binary filename is too long")));
        }
        Ok(filename)
    }

    fn matches_listed_filename(&self, kind: Kind, filename: &str) -> bool {
        let Some(suffix) = package::suffix(kind, filename) else {
            return false;
        };
        let separator = if kind == Kind::Debian { '_' } else { '-' };
        let Some(tail) = filename
            .strip_suffix(suffix)
            .and_then(|stem| stem.strip_prefix(self.name)?.strip_prefix(separator))
        else {
            return false;
        };
        let evr = if kind == Kind::Alpine {
            tail
        } else {
            let Some((evr, arch)) = tail.rsplit_once(separator) else {
                return false;
            };
            if !self.matches_arch(kind, arch) {
                return false;
            }
            evr
        };
        let (version, release) = evr
            .rsplit_once('-')
            .map_or((evr, None), |(version, release)| (version, Some(release)));
        let (epoch, version) = version
            .split_once(':')
            .map_or((None, version), |(epoch, version)| (Some(epoch), version));
        let epoch_matches = if matches!(kind, Kind::Debian | Kind::Alpine) {
            epoch.is_none()
        } else {
            effective_epoch(epoch) == effective_epoch(self.dep.epoch.as_deref())
        };
        self.dep.version.as_deref() == Some(version)
            && self.dep.release.as_deref() == release
            && epoch_matches
    }

    fn verification_error(&self, source: io::Error) -> DependencyError {
        DependencyError::Verification {
            dependency: self.location(),
            source,
        }
    }

    async fn cached(
        &self,
        path: PathBuf,
        verify_signatures: bool,
    ) -> Result<(PathBuf, io::Result<()>), DependencyError> {
        let is_rpm = self.is_rpm;
        let checksum = self.checksum;
        Ok(tokio::task::spawn_blocking(move || {
            let result = verify_file(&path, is_rpm, checksum, verify_signatures);
            (path, result)
        })
        .await?)
    }

    async fn download(
        &self,
        remote: &Remote<'_>,
        path: &Path,
        verify_signatures: bool,
    ) -> Result<(), DependencyError> {
        let parent = path.parent().expect("cache file always has a parent");
        tokio::fs::create_dir_all(parent).await?;
        // A private staging directory on the same filesystem avoids exposing
        // unverified bytes or disrupting builds already using the cache.
        let dir = tempfile::tempdir_in(parent)?;
        let staged = dir.path().join(self.rpm_filename());
        remote
            .download_binary(self.target, self.requested_filename(), &staged, None)
            .await
            .map_err(|source| DependencyError::Download {
                dependency: self.location(),
                source,
            })?;
        let (staged, verification) = self.cached(staged, verify_signatures).await?;
        verification.map_err(|error| self.verification_error(error))?;
        tokio::fs::rename(staged, path).await?;
        Ok(())
    }

    fn prepared(self, path: PathBuf, rpm_signature: RpmSignature) -> PreparedDependency<'a> {
        PreparedDependency {
            name: self.name,
            source: self.target,
            selection: self.dep,
            path,
            rpm_signature,
        }
    }
}

fn effective_epoch(epoch: Option<&str>) -> &str {
    epoch
        .map(|epoch| epoch.trim_start_matches('0'))
        .filter(|epoch| !epoch.is_empty())
        .unwrap_or("0")
}

fn package_arch(kind: Kind, build_arch: &str) -> &str {
    match (kind, build_arch) {
        (Kind::Debian, "noarch") => "all",
        (Kind::Debian, "x86_64") => "amd64",
        (Kind::Debian, "i486" | "i586" | "i686") => "i386",
        (Kind::Debian, "aarch64") => "arm64",
        (Kind::Debian, "armv4l" | "armv5l" | "armv6l" | "armv7el") => "armel",
        (Kind::Debian, "armv7hl" | "armv7l") => "armhf",
        (Kind::Debian, "ppc") => "powerpc",
        (Kind::Debian, "ppc64le") => "ppc64el",
        (Kind::Arch, "noarch") => "any",
        (_, arch) => arch,
    }
}

async fn prepare_archives(
    packages: &[Package<'_>],
    cache: &Path,
    kind: Kind,
    remote: Option<&Remote<'_>>,
) -> Result<Vec<PathBuf>, DependencyError> {
    let mut paths = Vec::with_capacity(packages.len());
    let mut groups = Vec::<(LogTarget<'_>, Vec<usize>)>::new();
    let mut sources = HashMap::new();
    let mut offline_errors = String::new();
    for (index, package) in packages.iter().enumerate() {
        let dir = package.archive_cache_dir(cache, kind);
        let cached = tokio::task::spawn_blocking(move || read_selection(&dir, kind)).await?;
        let cached = cached.and_then(|cached| {
            if let Some((path, metadata)) = cached {
                package.verify_metadata(kind, &metadata)?;
                package.verify_filename(kind, &metadata, cached_filename(&path)?)?;
                Ok(Some(path))
            } else {
                Ok(None)
            }
        });
        if remote.is_none() {
            match cached {
                Ok(Some(path)) => paths.push(Some(path)),
                Ok(None) => {
                    writeln!(
                        offline_errors,
                        "  {}: no cached package",
                        package.location()
                    )
                    .expect("writing to String cannot fail");
                }
                Err(error) => {
                    writeln!(offline_errors, "  {}: {error}", package.location())
                        .expect("writing to String cannot fail");
                }
            }
            continue;
        }
        let path = cached.map_err(|error| package.verification_error(error))?;
        if path.is_none() {
            let target = package.target;
            let source = (
                target.project,
                target.repository,
                target.arch,
                target.package,
            );
            let group = *sources.entry(source).or_insert_with(|| {
                groups.push((target, Vec::new()));
                groups.len() - 1
            });
            groups[group].1.push(index);
        }
        paths.push(path);
    }
    if !offline_errors.is_empty() {
        offline_errors.pop();
        return Err(DependencyError::Offline(offline_errors));
    }
    if let Some(remote) = remote {
        for (target, indices) in groups {
            fetch_archives(remote, cache, kind, target, packages, &indices, &mut paths).await?;
        }
    }
    Ok(paths
        .into_iter()
        .map(|path| path.expect("every dependency was cached or downloaded"))
        .collect())
}

async fn fetch_archives(
    remote: &Remote<'_>,
    cache: &Path,
    kind: Kind,
    target: LogTarget<'_>,
    packages: &[Package<'_>],
    indices: &[usize],
    paths: &mut [Option<PathBuf>],
) -> Result<(), DependencyError> {
    let source = format!(
        "{}/{}/{}/{}",
        target.project, target.repository, target.arch, target.package
    );
    let repository = target.package == "_repository";
    let binaries = if !repository
        && indices
            .iter()
            .any(|&index| packages[index].filename.is_none())
    {
        remote
            .dependency_binary_list(target)
            .await
            .map_err(|error| DependencyError::Download {
                dependency: source.clone(),
                source: error,
            })?
    } else {
        BinaryList::default()
    };
    let mut requests = HashMap::<&str, Vec<usize>>::new();
    let mut selectors = Vec::new();
    for &index in indices {
        let package = &packages[index];
        let name = if repository {
            package.name
        } else if let Some(filename) = &package.filename {
            filename
        } else {
            package.listed_filename(kind, &binaries)?
        };
        let entries = requests.entry(name).or_default();
        if entries.is_empty() {
            selectors.push(name);
        }
        entries.push(index);
    }
    for batch in selectors.chunks(cpio::BATCH_SIZE) {
        let verification = |error| DependencyError::Verification {
            dependency: source.clone(),
            source: error,
        };
        tokio::fs::create_dir_all(cache).await?;
        let dir = tempfile::tempdir_in(cache)?;
        let archive = dir.path().join("archive");
        remote
            .download_binary_archive(target, batch, &archive, cpio::MAX_ARCHIVE_SIZE)
            .await
            .map_err(|error| DependencyError::Download {
                dependency: source.clone(),
                source: error,
            })?;
        let count = batch.len();
        let (dir, members, unpacked) = tokio::task::spawn_blocking(move || {
            let members = dir.path().join("members");
            fs::create_dir(&members)?;
            let unpacked = cpio::unpack(&archive, &members, count)?;
            fs::remove_file(archive)?;
            Ok::<_, io::Error>((dir, members, unpacked))
        })
        .await?
        .map_err(verification)?;
        let mut seen = HashSet::with_capacity(count);
        let mut validated = Vec::with_capacity(count);
        for member in unpacked {
            let member_error = |error| DependencyError::Verification {
                dependency: format!("{source}/{}", member.name),
                source: error,
            };
            let suffix = package::suffix(kind, &member.name)
                .ok_or_else(|| member_error(corrupt("unexpected cpio member suffix")))?;
            let staged = members.join(&member.name);
            let (staged, metadata) = tokio::task::spawn_blocking(move || {
                let metadata = package::inspect(&staged, kind)?;
                Ok::<_, io::Error>((staged, metadata))
            })
            .await?
            .map_err(member_error)?;
            let selector = if repository {
                metadata.name.as_str()
            } else {
                &member.name
            };
            let (&selector, indices) = requests
                .get_key_value(selector)
                .filter(|&(&selector, _)| batch.contains(&selector))
                .ok_or_else(|| member_error(corrupt("unexpected cpio member")))?;
            if !seen.insert(selector) {
                return Err(member_error(corrupt(
                    "repeated cpio member for one dependency",
                )));
            }
            let filename = if repository && member.name.strip_suffix(suffix) == Some(selector) {
                metadata.filename(kind, suffix)
            } else {
                member.name
            };
            validate_binary_name(&filename).map_err(invalid)?;
            if filename.len() > cpio::MAX_FILENAME {
                return Err(verification(corrupt(
                    "canonical package filename is too long",
                )));
            }
            for &index in indices {
                let package = &packages[index];
                package
                    .verify_metadata(kind, &metadata)
                    .and_then(|()| package.verify_filename(kind, &metadata, &filename))
                    .map_err(|error| package.verification_error(error))?;
            }
            validated.push((indices, staged, filename, member.digest));
        }
        if let Some(missing) = batch.iter().find(|name| !seen.contains(*name)) {
            return Err(DependencyError::Verification {
                dependency: format!("{source}/{missing}"),
                source: corrupt("requested member missing from cpio archive"),
            });
        }
        // Publish nothing from this response until every member and the trailer passed validation.
        for (indices, staged, filename, digest) in validated {
            let entries: Vec<_> = indices
                .iter()
                .map(|&index| (index, packages[index].archive_cache_dir(cache, kind)))
                .collect();
            let published = tokio::task::spawn_blocking(move || {
                entries
                    .into_iter()
                    .map(|(index, entry)| {
                        publish_selection(&entry, &staged, &filename, &digest)
                            .map(|path| (index, path))
                            .map_err(|error| (index, error))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .await?
            .map_err(|(index, error)| packages[index].verification_error(error))?;
            for (index, path) in published {
                paths[index] = Some(path);
            }
        }
        drop(dir);
    }
    Ok(())
}

fn cached_filename(path: &Path) -> io::Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| corrupt("invalid cached package filename"))
}

fn read_selection(dir: &Path, kind: Kind) -> io::Result<Option<(PathBuf, Metadata)>> {
    let selected = dir.join("selected");
    match selected.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(stat) if stat.is_file() => {}
        Ok(_) => return Err(corrupt("cache selection is not a regular file")),
        Err(error) => return Err(error),
    }
    let mut content = String::new();
    File::open(selected)?
        .take((64 + 1 + cpio::MAX_FILENAME + 2) as u64)
        .read_to_string(&mut content)?;
    let (digest, filename) = content
        .strip_suffix('\n')
        .and_then(|content| content.split_once('\n'))
        .filter(|(digest, filename)| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && filename.len() <= cpio::MAX_FILENAME
                && package::suffix(kind, filename).is_some()
        })
        .ok_or_else(|| corrupt("invalid cache selection"))?;
    validate_binary_name(filename).map_err(|_| corrupt("invalid cached package filename"))?;
    let path = dir.join(digest).join(filename);
    verify_digest(&path, digest)?;
    let metadata = package::inspect(&path, kind)?;
    Ok(Some((path, metadata)))
}

fn verify_digest(path: &Path, expected: &str) -> io::Result<()> {
    let stat = path.symlink_metadata()?;
    if !stat.is_file() || stat.len() > cpio::MAX_PACKAGE_SIZE {
        return Err(corrupt("cached package is not a bounded regular file"));
    }
    let mut sha = Sha256::new();
    digest(File::open(path)?.take(cpio::MAX_PACKAGE_SIZE + 1), &mut sha)?;
    if hex(&sha.finalize()) != expected {
        return Err(corrupt("cached package SHA-256 mismatch"));
    }
    Ok(())
}

fn publish_selection(
    dir: &Path,
    staged: &Path,
    filename: &str,
    digest: &[u8; 32],
) -> io::Result<PathBuf> {
    let digest = hex(digest);
    let object_dir = dir.join(&digest);
    fs::create_dir_all(&object_dir)?;
    let path = object_dir.join(filename);
    match fs::hard_link(staged, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            verify_digest(&path, &digest)?;
        }
        Err(error) => return Err(error),
    }
    let mut selection = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(selection, "{digest}\n{filename}")?;
    match selection.persist_noclobber(dir.join("selected")) {
        Ok(_) => Ok(path),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            // A concurrent build may have published these same verified bytes.
            let selected = dir.join("selected");
            let mut recorded = String::new();
            File::open(selected)?
                .take((64 + 1 + cpio::MAX_FILENAME + 2) as u64)
                .read_to_string(&mut recorded)?;
            if recorded == format!("{digest}\n{filename}\n") {
                Ok(path)
            } else {
                Err(corrupt(
                    "concurrent build published a different cache selection",
                ))
            }
        }
        Err(error) => Err(error.error),
    }
}

fn cache_miss(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

fn corrupt(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn hex_md5(text: &str) -> [u8; 16] {
    fn digit(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            _ => byte - b'a' + 10,
        }
    }
    // The model's Md5 type has already checked length and lower-case hexadecimal.
    let mut checksum = [0; 16];
    for (byte, &[high, low]) in checksum.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = (digit(high) << 4) | digit(low);
    }
    checksum
}

fn digest(mut input: impl io::Read, digest: &mut impl md5::Digest) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        digest.update(&buffer[..n]);
    }
}

fn verify_file(
    path: &Path,
    is_rpm: bool,
    checksum: Option<[u8; 16]>,
    verify_signatures: bool,
) -> io::Result<()> {
    if !path.symlink_metadata()?.is_file() {
        return Err(corrupt("cache entry is not a regular file"));
    }
    let file = File::open(path)?;
    if !is_rpm {
        let mut md5 = Md5::new();
        digest(file, &mut md5)?;
        if checksum != Some(md5.finalize().into()) {
            return Err(corrupt("hdrmd5 mismatch"));
        }
        return Ok(());
    }
    let (has_payload_md5, ..) = rpm_checksum(&mut BufReader::new(file), checksum)?;
    if verify_signatures || !has_payload_md5 {
        verify_rpm(path, verify_signatures, !has_payload_md5)?;
    }
    Ok(())
}

/// The RPM header prefix consists of four big-endian words.
struct RpmHeader {
    count: u64,
    size: u64,
}

impl RpmHeader {
    fn read(reader: &mut impl io::Read) -> io::Result<Self> {
        let [magic, _, count, size] = read_words(reader)?;
        if magic != 0x8eade801 {
            return Err(corrupt("invalid RPM header magic"));
        }
        Ok(Self {
            count: count.into(),
            size: size.into(),
        })
    }

    fn len(&self) -> u64 {
        16 + self.count * 16 + self.size
    }
}

fn read_words(reader: &mut impl io::Read) -> io::Result<[u32; 4]> {
    let mut buffer = [0; 16];
    reader.read_exact(&mut buffer)?;
    let mut words = [0; 4];
    for (word, bytes) in words.iter_mut().zip(buffer.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    Ok(words)
}

fn rpm_checksum(
    reader: &mut BufReader<File>,
    expected: Option<[u8; 16]>,
) -> io::Result<(bool, u64, RpmHeader)> {
    const LEAD_LEN: u64 = 96;
    const SIGTAG_MD5: u32 = 1004;
    const SIGTAG_SHA256: u32 = 273;
    let file_len = reader.get_ref().metadata()?.len();
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    if magic != [0xed, 0xab, 0xee, 0xdb] {
        return Err(corrupt("not an RPM package"));
    }
    reader.seek(SeekFrom::Start(LEAD_LEN))?;
    let signature = RpmHeader::read(reader)?;
    let main_start = LEAD_LEN + signature.len().next_multiple_of(8);
    // Apply RPM's signature index limit and reject impossible offsets before scanning.
    if signature.count >= 0x1_0000 || main_start + 16 > file_len {
        return Err(corrupt("invalid RPM signature header size"));
    }
    let mut md5_offset = None;
    let mut sha256_offset = None;
    for _ in 0..signature.count {
        let [tag, kind, offset, count] = read_words(reader)?;
        let offset = u64::from(offset);
        match tag {
            SIGTAG_MD5 if kind == 7 && count == 16 && offset + 16 <= signature.size => {
                md5_offset = Some(offset);
            }
            SIGTAG_SHA256 if kind == 6 && count == 1 && offset + 65 <= signature.size => {
                sha256_offset = Some(offset);
            }
            SIGTAG_MD5 | SIGTAG_SHA256 => return Err(corrupt("invalid RPM checksum entry")),
            _ => {}
        }
    }
    let data_start = LEAD_LEN + 16 + signature.count * 16;
    reader.seek(SeekFrom::Start(main_start))?;
    let main = RpmHeader::read(reader)?;
    if main_start + main.len() >= file_len {
        return Err(corrupt("truncated RPM header or missing payload"));
    }
    if let Some(offset) = md5_offset {
        reader.seek(SeekFrom::Start(data_start + offset))?;
        let mut stored = [0; 16];
        reader.read_exact(&mut stored)?;
        if expected.is_some_and(|expected| expected != stored) {
            return Err(corrupt("hdrmd5 mismatch"));
        }
        reader.seek(SeekFrom::Start(main_start))?;
        let mut md5 = Md5::new();
        digest(reader, &mut md5)?;
        if stored != <[u8; 16]>::from(md5.finalize()) {
            return Err(corrupt("RPM header or payload checksum mismatch"));
        }
        return Ok((true, main_start, main));
    }
    // The backend's RPM importer (libsolv) uses the first 16 bytes of the
    // SHA-256 header digest as hdrmd5 if the legacy MD5 tag is absent.
    if let Some(offset) = sha256_offset {
        reader.seek(SeekFrom::Start(data_start + offset))?;
        let mut stored = [0; 65];
        reader.read_exact(&mut stored)?;
        reader.seek(SeekFrom::Start(main_start))?;
        let mut sha256 = Sha256::new();
        digest(reader.take(main.len()), &mut sha256)?;
        let actual = sha256.finalize();
        if stored[64] != 0
            || !actual
                .iter()
                .zip(stored.as_chunks::<2>().0)
                .all(|(byte, pair)| {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    *pair == [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]
                })
        {
            return Err(corrupt("RPM header checksum mismatch"));
        }
        if expected.is_some_and(|expected| expected != actual[..16]) {
            return Err(corrupt("hdrmd5 mismatch"));
        }
        return Ok((false, main_start, main));
    }
    Err(corrupt("RPM has no supported header checksum"))
}

fn verify_rpm_identity(
    reader: &mut BufReader<File>,
    main_start: u64,
    main: &RpmHeader,
    selection: &BuildDependency,
    filename: &str,
) -> io::Result<String> {
    const STRING: u32 = 6;
    const INT32: u32 = 4;
    const TAGS: [(u32, u32); 5] = [
        (1000, STRING), // Name
        (1001, STRING), // Version
        (1002, STRING), // Release
        (1003, INT32),  // Epoch
        (1022, STRING), // Architecture
    ];
    // Bound both the index scan and the declared data store before following offsets.
    if main.count > 0x000f_ffff || main.size > 0x0fff_ffff {
        return Err(corrupt("invalid RPM main header size"));
    }
    let mut offsets = [None; TAGS.len()];
    reader.seek(SeekFrom::Start(main_start + 16))?;
    for _ in 0..main.count {
        let [tag, kind, offset, count] = read_words(reader)?;
        let Some(index) = TAGS.iter().position(|&(known, _)| known == tag) else {
            continue;
        };
        let offset = u64::from(offset);
        let min_size = if kind == INT32 { 4 } else { 1 };
        if kind != TAGS[index].1
            || count != 1
            || offset + min_size > main.size
            || offsets[index].replace(offset).is_some()
        {
            return Err(corrupt("invalid RPM identity entry"));
        }
    }

    let store = main_start + 16 + main.count * 16;
    let mut read_string = |offset: Option<u64>, buffer: &mut [u8]| -> io::Result<usize> {
        let offset = offset.ok_or_else(|| corrupt("missing RPM identity entry"))?;
        reader.seek(SeekFrom::Start(store + offset))?;
        let limit = (main.size - offset).min(buffer.len() as u64) as usize;
        let mut used = 0;
        while used < limit {
            let bytes = reader.fill_buf()?;
            let bytes = &bytes[..bytes.len().min(limit - used)];
            if bytes.is_empty() {
                break;
            }
            let end = bytes.iter().position(|&byte| byte == 0);
            let size = end.unwrap_or(bytes.len());
            buffer[used..used + size].copy_from_slice(&bytes[..size]);
            used += size;
            if end.is_some() {
                if used != 0 {
                    return Ok(used);
                }
                break;
            }
            reader.consume(size);
        }
        Err(corrupt("invalid RPM identity string"))
    };
    let inferred = if selection.binary.is_none() {
        filename
            .strip_suffix(".rpm")
            .and_then(|stem| stem.rsplit_once('.').map(|(_, arch)| arch))
    } else {
        None
    };
    let name = selection
        .name
        .as_deref()
        .ok_or_else(|| corrupt("buildinfo RPM selection has no name"))?;
    let mut buffer = [0; 4096];
    for (offset, expected, mismatch) in [
        (offsets[0], Some(name), "RPM name does not match buildinfo"),
        (
            offsets[1],
            selection.version.as_deref(),
            "RPM version does not match buildinfo",
        ),
        (
            offsets[2],
            selection
                .release
                .as_deref()
                .filter(|release| !release.is_empty())
                .or_else(|| selection.binary.is_none().then_some("0")),
            "RPM release does not match buildinfo",
        ),
    ] {
        let size = read_string(offset, &mut buffer)?;
        if expected.is_some_and(|expected| expected.as_bytes() != &buffer[..size]) {
            return Err(corrupt(mismatch));
        }
    }
    let arch_size = read_string(offsets[4], &mut buffer)?;
    let arch =
        str::from_utf8(&buffer[..arch_size]).map_err(|_| corrupt("invalid RPM architecture"))?;
    if matches!(arch, "src" | "nosrc")
        || selection
            .arch
            .as_ref()
            .map(Arch::as_str)
            .or(inferred)
            .is_some_and(|expected| expected != arch)
    {
        return Err(corrupt("RPM architecture does not match buildinfo"));
    }
    let epoch = if let Some(offset) = offsets[3] {
        reader.seek(SeekFrom::Start(store + offset))?;
        let mut epoch = [0; 4];
        reader.read_exact(&mut epoch)?;
        u32::from_be_bytes(epoch)
    } else {
        0
    };
    if effective_epoch(selection.epoch.as_deref()).parse::<u32>() != Ok(epoch) {
        return Err(corrupt("RPM epoch does not match buildinfo"));
    }
    Ok(arch.to_owned())
}

fn verify_rpm(path: &Path, verify_signatures: bool, verify_payload: bool) -> io::Result<()> {
    let mut command = Command::new("rpm");
    command.env("LC_ALL", "C").arg("-Kv");
    if !verify_signatures {
        command.arg("--nosignature");
    }
    let output = command.arg(path).output().map_err(|source| {
        io::Error::other(format!("could not run rpm to verify the package: {source}"))
    })?;
    let detail = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let reason = if errors.trim().is_empty() {
            &detail
        } else {
            &errors
        };
        let bad_payload = verify_payload
            && detail.lines().map(str::trim_start).any(|line| {
                line.starts_with("Payload ")
                    && line
                        .split_once(" digest: ")
                        .is_some_and(|(_, result)| result.starts_with("BAD"))
            });
        let kind = if bad_payload || !verify_signatures {
            io::ErrorKind::InvalidData
        } else {
            io::ErrorKind::PermissionDenied
        };
        return Err(io::Error::new(
            kind,
            format!("RPM verification failed: {}", reason.trim()),
        ));
    }
    if verify_payload && !has_rpm_check(&detail, |line| line.starts_with("Payload ")) {
        return Err(corrupt("RPM payload digest could not be verified"));
    }
    if verify_signatures
        && !has_rpm_check(&detail, |line| {
            line.split_ascii_whitespace()
                .any(|word| word.trim_end_matches(',').eq_ignore_ascii_case("signature"))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RPM signature is missing or not trusted by the local RPM keyring",
        ));
    }
    Ok(())
}

fn has_rpm_check(output: &str, check: impl Fn(&str) -> bool) -> bool {
    // A successful digest-only check (or a filename printed as a heading)
    // must not be accepted as a verified cryptographic signature.
    output.lines().any(|line| {
        line.starts_with([' ', '\t']) && line.trim().strip_suffix(": OK").is_some_and(&check)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"<buildinfo>
  <arch>x86_64</arch>
  <bdep name="filesystem" preinstall="1" runscripts="1" notmeta="1" version="1" release="2" arch="noarch" project="Base:OS" repository="standard"/>
  <bdep name="toolchain" sysroot="1" vminstall="1" noinstall="0" installonly="1" project="Next" repository="sdk" repoarch="aarch64" package="compiler:bootstrap" binary="toolchain.rpm"/>
  <bdep name="debugger" noinstall="1" version="2" arch="x86_64" project="Base:OS" repository="standard"/>
  <bdep name="extra.tar" version="" repoarch="src" project="Base:OS" package="example"/>
</buildinfo>"#;

    fn offline(cache_dir: &Path) -> DependencyOptions<'_> {
        DependencyOptions {
            remote: None,
            api_url: "https://obs.example",
            cache_dir,
            build_arch: "x86_64",
            verify_signatures: false,
        }
    }

    fn fake_rpm(payload: &[u8]) -> Vec<u8> {
        rpm_with_entries(&[], payload)
    }

    fn rpm_with_entries(entries: &[(u32, u32, &[u8])], payload: &[u8]) -> Vec<u8> {
        let size = entries.iter().map(|entry| entry.2.len() as u32).sum();
        let mut main = Vec::new();
        for word in [0x8eade801_u32, 0, entries.len() as u32, size] {
            main.extend_from_slice(&word.to_be_bytes());
        }
        let mut offset = 0;
        for &(tag, kind, bytes) in entries {
            for word in [tag, kind, offset, 1] {
                main.extend_from_slice(&word.to_be_bytes());
            }
            offset += bytes.len() as u32;
        }
        for &(_, _, bytes) in entries {
            main.extend_from_slice(bytes);
        }
        main.extend_from_slice(payload);
        let mut rpm = vec![0; 96];
        rpm[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        for word in [0x8eade801_u32, 0, 1, 16, 1004, 7, 0, 16] {
            rpm.extend_from_slice(&word.to_be_bytes());
        }
        rpm.extend_from_slice(&Md5::digest(&main));
        rpm.extend_from_slice(&main);
        rpm
    }

    fn fake_sha256_rpm(payload: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut header = [0; 16];
        header[..4].copy_from_slice(&[0x8e, 0xad, 0xe8, 1]);
        let digest = Sha256::digest(header);
        let mut rpm = vec![0; 96];
        rpm[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        for word in [0x8eade801_u32, 0, 1, 65, 273, 6, 0, 1] {
            rpm.extend_from_slice(&word.to_be_bytes());
        }
        rpm.extend_from_slice(hex(&digest).as_bytes());
        rpm.extend_from_slice(&[0; 8]);
        rpm.extend_from_slice(&header);
        rpm.extend_from_slice(payload);
        (rpm, digest[..16].try_into().expect("truncated digest"))
    }

    #[test]
    fn buildinfo_error_is_not_an_empty_successful_build() {
        let error = BuildDependencies::parse(
            b"<buildinfo><error>unresolvable: nothing provides rpm</error></buildinfo>",
        )
        .expect_err("scheduler error");
        assert!(error.to_string().contains("nothing provides rpm"));
        assert!(BuildDependencies::parse(b"<status/>").is_err());
    }

    #[test]
    fn package_listing_requires_one_matching_filename_without_guessing_a_suffix() {
        let deps = BuildDependencies::parse(
            br#"<buildinfo><bdep name="pkg-tools" version="2" release="3" arch="any"
                project="Deps" repository="standard" package="tools"
                hdrmd5="00000000000000000000000000000000"/></buildinfo>"#,
        )
        .expect("buildinfo");
        let package = Package::new(
            &deps.0.build_dependencies[0],
            "x86_64",
            "x86_64",
            Kind::Arch,
        )
        .expect("package");
        let mut listing: BinaryList = xml::from_str(
            r#"<binarylist>
            <binary filename="pkg-tools-2-3-x86_64.pkg.tar.gz"/>
            <binary filename="pkg-tools-2-3-any.pkg.tar.xz"/>
            <binary filename="pkg-tools-2-3-any.pkg.tar.xz.sig"/>
            <binary filename="pkg-tools-2-3-any.pkg.tar.zst"/>
            <binary filename="pkg-tools-2-4-any.pkg.tar.gz"/>
            </binarylist>"#,
        )
        .expect("binary listing");
        assert!(
            package
                .listed_filename(Kind::Arch, &listing)
                .expect_err("ambiguous package")
                .to_string()
                .contains("ambiguous binary")
        );
        listing.binaries.remove(3);
        assert_eq!(
            package
                .listed_filename(Kind::Arch, &listing)
                .expect("unique package filename"),
            "pkg-tools-2-3-any.pkg.tar.xz"
        );
    }

    #[test]
    fn alpine_requires_version_and_hdrmd5_even_with_an_explicit_binary() {
        for (fields, expected) in [
            (
                "hdrmd5='68da2315549125ed1316d027f55e8150'",
                "has no version",
            ),
            ("version='1.37.0' release='r24'", "has no hdrmd5"),
        ] {
            let xml = format!(
                "<buildinfo><bdep name='busybox-binsh' project='Deps' repository='standard' \
                 binary='busybox-binsh-1.37.0-r24.apk' {fields}/></buildinfo>"
            );
            let deps = BuildDependencies::parse(xml.as_bytes()).unwrap();
            let error = Package::new(
                &deps.0.build_dependencies[0],
                "x86_64",
                "x86_64",
                Kind::Alpine,
            )
            .err()
            .unwrap();
            assert!(error.to_string().contains(expected));
        }
    }

    #[tokio::test]
    async fn prepare_uses_source_coordinates_and_preserves_install_flags() {
        let cache = tempfile::tempdir().expect("dependency cache");
        let options = offline(cache.path());
        let deps = BuildDependencies::parse(FIXTURE.as_bytes()).expect("buildinfo");
        let namespace = cache
            .path()
            .join(api_cache_key(options.api_url))
            .join("binaries");
        for (dep, expected_source, filename) in [
            (
                &deps.0.build_dependencies[0],
                "Base:OS/standard/x86_64/_repository/filesystem",
                "filesystem-1-2.noarch.rpm",
            ),
            (
                &deps.0.build_dependencies[1],
                "Next/sdk/aarch64/compiler:bootstrap/toolchain.rpm",
                "toolchain.rpm",
            ),
            (
                &deps.0.build_dependencies[2],
                "Base:OS/standard/x86_64/_repository/debugger",
                "debugger-2-0.x86_64.rpm",
            ),
        ] {
            let package =
                Package::new(dep, "x86_64", "x86_64", Kind::Rpm).expect("valid build dependency");
            assert_eq!(package.location(), expected_source);
            let path = package.cache_path(&namespace);
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some(filename)
            );
            std::fs::create_dir_all(path.parent().expect("cache parent")).expect("cache directory");
            std::fs::write(&path, fake_rpm(b"test payload")).expect("cache entry");
        }
        let inputs = deps.prepare(options, Kind::Rpm).await.expect("inputs");
        let [filesystem, toolchain, debugger] = inputs.packages() else {
            panic!("expected three binaries and no extra source input");
        };
        assert_eq!(filesystem.name, "filesystem");
        assert_eq!(toolchain.name, "toolchain");
        assert_eq!(debugger.name, "debugger");
        assert_eq!(toolchain.source.arch, "aarch64");
        assert_eq!(toolchain.source.package, "compiler:bootstrap");
        assert_eq!(filesystem.selection.preinstall, Some(true));
        assert_eq!(filesystem.selection.runscripts, Some(true));
        assert_eq!(toolchain.selection.sysroot, Some(true));
        assert_eq!(toolchain.selection.vminstall, Some(true));
        assert_eq!(toolchain.selection.installonly, Some(true));
        assert_eq!(toolchain.selection.noinstall, Some(false));
        assert_eq!(debugger.selection.noinstall, Some(true));
        assert_eq!(toolchain.rpm_signature, RpmSignature::Skipped);
    }

    #[tokio::test]
    async fn offline_reports_missing_and_corrupt_entries_without_writing_cache() {
        let cache = tempfile::tempdir().expect("dependency cache");
        let options = offline(cache.path());
        let deps = BuildDependencies::parse(FIXTURE.as_bytes()).expect("buildinfo");
        let namespace = cache
            .path()
            .join(api_cache_key(options.api_url))
            .join("binaries");
        let package = Package::new(&deps.0.build_dependencies[0], "x86_64", "x86_64", Kind::Rpm)
            .expect("valid build dependency");
        let path = package.cache_path(&namespace);
        std::fs::create_dir_all(path.parent().expect("cache parent")).expect("cache directory");
        std::fs::write(&path, b"corrupt").expect("cache entry");
        let error = deps
            .prepare(options, Kind::Rpm)
            .await
            .expect_err("offline cache error");
        let error = error.to_string();
        for name in ["filesystem", "toolchain", "debugger"] {
            assert!(
                error.contains(name),
                "dependency {name} missing from {error}"
            );
        }
        assert_eq!(
            std::fs::read(path).expect("unchanged cache entry"),
            b"corrupt"
        );
        assert!(!namespace.join("Next").exists());
    }

    #[test]
    fn validates_pinned_md5_and_detects_corruption_even_without_signatures() {
        let cache = tempfile::tempdir().expect("dependency cache");
        let path = cache.path().join("dep.rpm");
        let mut rpm = fake_rpm(b"test payload");
        let checksum = rpm[128..144].try_into().expect("RPM checksum");
        std::fs::write(&path, &rpm).expect("write package");
        assert!(verify_file(&path, true, Some(checksum), false).is_ok());
        let mismatch = verify_file(&path, true, Some([0; 16]), false).expect_err("wrong pin");
        assert_eq!(mismatch.to_string(), "hdrmd5 mismatch");
        *rpm.last_mut().expect("test payload") ^= 1;
        std::fs::write(&path, rpm).expect("write corrupted package");
        let mismatch =
            verify_file(&path, true, Some(checksum), false).expect_err("corrupt payload");
        assert_eq!(
            mismatch.to_string(),
            "RPM header or payload checksum mismatch"
        );
    }

    #[test]
    fn staged_rpm_rejects_wrong_identity_even_with_a_valid_internal_checksum() {
        let buildinfo = BuildDependencies::parse(
            br#"<buildinfo><bdep name="tool" epoch="01" version="2" release="3" arch="noarch"
                 project="Deps" repository="standard" binary="tool-2-3.noarch.rpm" vminstall="1"/>
                 </buildinfo>"#,
        )
        .unwrap();
        let selection = &buildinfo.info().build_dependencies[0];
        let package = Package::new(selection, "x86_64", "x86_64", Kind::Rpm).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let prepared = package.prepared(
            cache
                .path()
                .join("absent-cache")
                .join("tool-2-3.noarch.rpm"),
            RpmSignature::Skipped,
        );
        let staged = cache.path().join("tool-2-3.noarch.rpm");
        let entries: [(u32, u32, &[u8]); 5] = [
            (1000, 6, b"tool\0"),
            (1001, 6, b"2\0"),
            (1002, 6, b"3\0"),
            (1003, 4, &[0, 0, 0, 1]),
            (1022, 6, b"noarch\0"),
        ];
        fs::write(&staged, rpm_with_entries(&entries, b"test payload")).unwrap();
        assert_eq!(prepared.verify_copy(&staged).unwrap(), "noarch");
        assert_eq!(prepared.selection.vminstall, Some(true));
        let renamed = cache.path().join("other.rpm");
        fs::copy(&staged, &renamed).unwrap();
        assert!(
            prepared
                .verify_copy(&renamed)
                .unwrap_err()
                .to_string()
                .contains("filename")
        );
        for (index, value, field) in [
            (0, b"wrong\0".as_slice(), "name"),
            (1, b"9\0".as_slice(), "version"),
            (2, b"9\0".as_slice(), "release"),
            (3, &[0, 0, 0, 2], "epoch"),
            (4, b"x86_64\0".as_slice(), "architecture"),
        ] {
            let mut wrong = entries;
            wrong[index].2 = value;
            fs::write(&staged, rpm_with_entries(&wrong, b"test payload")).unwrap();
            assert!(
                prepared
                    .verify_copy(&staged)
                    .unwrap_err()
                    .to_string()
                    .contains(field)
            );
        }
    }

    #[test]
    fn supports_backend_pin_for_rpm_without_legacy_md5() {
        let cache = tempfile::tempdir().expect("dependency cache");
        let path = cache.path().join("dep.rpm");
        let (rpm, checksum) = fake_sha256_rpm(b"test payload");
        std::fs::write(&path, &rpm).expect("write package");
        let verify = |checksum| {
            let mut input = BufReader::new(File::open(&path).expect("open package"));
            rpm_checksum(&mut input, checksum).map(|(has_payload_md5, ..)| has_payload_md5)
        };
        assert!(!verify(Some(checksum)).expect("valid SHA-256 pin"));
        assert_eq!(
            verify(Some([0; 16]))
                .expect_err("wrong SHA-256 pin")
                .to_string(),
            "hdrmd5 mismatch"
        );
    }

    #[test]
    fn digest_and_untrusted_signature_output_do_not_count_as_verified_signatures() {
        let signature = |line: &str| line.contains("Signature");
        assert!(!has_rpm_check(
            "/var/cache/Signature: OK\n    Payload SHA256 digest: OK\n    Header Signature, key ID abcd: NOKEY",
            signature
        ));
        assert!(has_rpm_check(
            "    Header V4 RSA/SHA256 Signature, key ID abcd: OK",
            signature
        ));
    }

    #[tokio::test]
    async fn offline_never_reuses_the_same_filename_from_a_different_api_or_version() {
        let cache = tempfile::tempdir().expect("dependency cache");
        let options = offline(cache.path());
        let deps = BuildDependencies::parse(FIXTURE.as_bytes()).expect("buildinfo");
        let mut other_version = deps.0.build_dependencies[1].clone();
        other_version.epoch = Some("1".to_owned());
        let expected = Package::new(&deps.0.build_dependencies[1], "x86_64", "x86_64", Kind::Rpm)
            .expect("valid build dependency");
        let other_version = Package::new(&other_version, "x86_64", "x86_64", Kind::Rpm)
            .expect("valid build dependency");
        for path in [
            other_version.cache_path(
                &cache
                    .path()
                    .join(api_cache_key(options.api_url))
                    .join("binaries"),
            ),
            expected.cache_path(
                &cache
                    .path()
                    .join(api_cache_key("https://other.example"))
                    .join("binaries"),
            ),
        ] {
            std::fs::create_dir_all(path.parent().expect("cache parent")).expect("cache directory");
            std::fs::write(path, fake_rpm(b"test payload")).expect("cache entry");
        }
        let error = deps
            .prepare(options, Kind::Rpm)
            .await
            .expect_err("offline cache error");
        assert!(
            error
                .to_string()
                .contains("compiler:bootstrap/toolchain.rpm")
        );
    }
}
