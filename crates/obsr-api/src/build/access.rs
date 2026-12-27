//! Build access checks and source package resolution.

use std::{collections::HashSet, sync::Arc};

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use obsr_backend::{Backend, ByteRange, ContentRange, Download, LogEntry, YoctoDownloadKey};
use obsr_db::{build::binaries::Binary, yocto::results::unit_artifacts};
use obsr_model::{
    types::{FileName, MultibuildName, PackageName, ProjectName, Prpa, Sha256},
    yocto::LayerPath,
};
use sha2::{Digest as _, Sha256 as PathHasher};
use time::OffsetDateTime;

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, PackageScope, Subject},
    error::ApiError,
    source::invalid,
};

pub(crate) async fn results(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<i64, Denial> {
    Ok(state.authz.project(subject, project).await?.id())
}

pub(crate) fn source_package(package: &MultibuildName) -> Result<PackageName, ApiError> {
    source_name(package).parse().map_err(|_| invalid("package"))
}

fn source_name(package: &MultibuildName) -> &str {
    // Flavors share their source package's policy. Generated products and
    // patchinfos have a colon in the source package name itself.
    let name = package.as_str();
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

/// A source restriction filters artifacts; other authorization failures still fail the read.
pub(crate) fn package_source_access(scope: &PackageScope<'_>) -> Result<bool, ApiError> {
    match scope.source_access() {
        Ok(()) => Ok(true),
        Err(Denial::SourceAccess) => Ok(false),
        Err(other) => Err(other.into()),
    }
}

pub(crate) struct YoctoBinary {
    pub(crate) filename: FileName,
    pub(crate) size: u64,
    path: LayerPath,
    sha256: Sha256,
}

pub(crate) struct YoctoBinaries {
    pub(crate) files: Vec<YoctoBinary>,
    pub(crate) finished_at: Option<OffsetDateTime>,
    key: Option<YoctoDownloadKey>,
}

impl YoctoBinaries {
    pub(crate) fn key(&self) -> Result<&YoctoDownloadKey, ApiError> {
        self.key.as_ref().ok_or_else(ApiError::missing)
    }

    pub(crate) fn get(&self, name: &FileName) -> Option<&YoctoBinary> {
        self.files.iter().find(|file| &file.filename == name)
    }

    pub(crate) fn filter_sources(&mut self) {
        let debian = has_debian_sources(self.files.iter().map(|file| yocto_basename(&file.path)));
        let visible = file_filter(false, debian);
        self.files
            .retain(|file| visible(yocto_basename(&file.path)));
    }
}

impl YoctoBinary {
    pub(crate) async fn head(
        &self,
        backend: &Backend,
        key: &YoctoDownloadKey,
    ) -> Result<LogEntry, ApiError> {
        let head = backend
            .head_yocto_artifact(key, &self.path, &self.sha256)
            .await?;
        if head.len != self.size {
            return Err(ApiError::missing());
        }
        Ok(head)
    }

    pub(crate) async fn open(
        &self,
        backend: &Backend,
        key: &YoctoDownloadKey,
        range: Option<ByteRange>,
    ) -> Result<Download, ApiError> {
        let download = backend
            .open_yocto_artifact(key, &self.path, &self.sha256, range)
            .await?;
        let size = download
            .content_range
            .map_or(download.len, |range| range.complete_length);
        let digest = download
            .etag
            .as_deref()
            .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"'));
        if size != self.size
            || digest != Some(self.sha256.as_str())
            || !matches_range(self.size, range, download.content_range)
        {
            return Err(ApiError::missing());
        }
        Ok(download)
    }

    pub(crate) fn etag(&self) -> String {
        format!("\"{}\"", self.sha256)
    }
}

fn matches_range(size: u64, requested: Option<ByteRange>, served: Option<ContentRange>) -> bool {
    let Some(requested) = requested else {
        return served.is_none();
    };
    let (Some(end), Some(served)) = (size.checked_sub(1), served) else {
        return false;
    };
    let expected = match requested {
        ByteRange::Inclusive { start, end: last } => (start, last.min(end)),
        ByteRange::From(start) => (start, end),
        ByteRange::Suffix(len) => (size.saturating_sub(len), end),
    };
    (served.start, served.end) == expected
}

pub(crate) fn yocto_backend(state: &AppState) -> Result<&Arc<Backend>, ApiError> {
    state.worker_components.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
            "Build service unavailable",
        )
    })
}

fn yocto_control_file(path: &str) -> bool {
    matches!(
        path,
        "TRAILER!!!"
            | "_buildconfig"
            | "_buildenv"
            | "_buildinfo"
            | "_history"
            | "_jobhistory"
            | "_log"
            | "_repository"
            | "_result"
            | "_statistics"
    )
}

/// Preserve ordinary flat names. Other paths get a stable single-segment
/// alias, retaining their basename suffix for osc's package filters.
fn yocto_artifact_name(path: &LayerPath, used: &mut HashSet<String>) -> Result<FileName, ApiError> {
    if let Ok(flat) = path.as_str().parse() {
        return Ok(flat);
    }
    let basename = yocto_basename(path);
    // Leave room below NAME_MAX for the alias prefix and collision counter.
    let basename = &basename[basename.ceil_char_boundary(basename.len().saturating_sub(180))..];
    let digest = URL_SAFE_NO_PAD.encode(PathHasher::digest(path.as_str()));
    let mut alias = format!("yocto-{digest}--{basename}");
    let mut collision = 0usize;
    while !used.insert(alias.clone()) {
        collision += 1;
        alias = format!("yocto-{digest}-{collision}--{basename}");
    }
    alias.try_into().map_err(ApiError::internal)
}

fn yocto_basename(path: &LayerPath) -> &str {
    let path = path.as_str();
    path.rsplit_once('/').map_or(path, |(_, basename)| basename)
}

/// List committed artifacts under single-segment names for an exact composition unit.
/// `None` denotes a non-composition target, not an empty unit result.
pub(crate) async fn yocto_package_files(
    state: &AppState,
    principal: &Principal,
    target: &Prpa,
    package: &MultibuildName,
) -> Result<Option<YoctoBinaries>, ApiError> {
    let Some(latest) = super::yocto::latest_success(state, principal, target, package).await?
    else {
        return Ok(None);
    };
    let Some(result) = latest.result else {
        return Ok(Some(YoctoBinaries {
            files: Vec::new(),
            finished_at: None,
            key: None,
        }));
    };
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let artifacts = unit_artifacts(&mut conn, result.job, package)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);
    // Reserve flat names before assigning aliases, regardless of path order.
    let mut names: HashSet<_> = artifacts
        .iter()
        .filter(|artifact| !artifact.path.contains('/') && !yocto_control_file(&artifact.path))
        .map(|artifact| artifact.path.clone())
        .collect();
    let files = artifacts
        .into_iter()
        .filter(|artifact| !yocto_control_file(&artifact.path))
        .map(|artifact| {
            let path = LayerPath::try_from(artifact.path).map_err(ApiError::internal)?;
            Ok(YoctoBinary {
                filename: yocto_artifact_name(&path, &mut names)?,
                path,
                size: artifact.size,
                sha256: artifact.sha256,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Some(YoctoBinaries {
        key: Some(YoctoDownloadKey::new(
            target.clone(),
            package.clone(),
            result.job,
        )),
        finished_at: Some(result.finished_at),
        files,
    }))
}

/// OBS filtersources applies the Debian allowlist to the whole directory,
/// before narrowing it to a requested filename or cpio member set.
pub(crate) fn package_filter(source: bool, files: &[Binary]) -> impl Fn(&str) -> bool + use<> {
    let debian = !source && has_debian_sources(files.iter().map(|row| row.file.filename.as_str()));
    file_filter(source, debian)
}

fn has_debian_sources<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    names.any(|name| name.ends_with(".dsc") || name.ends_with(".sdeb"))
}

fn file_filter(source: bool, debian: bool) -> impl Fn(&str) -> bool + use<> {
    move |name| {
        if debian {
            name.ends_with(".deb")
                || name.ends_with("-appdata.xml")
                || name.ends_with(".appdata.xml")
                || name == "_modulemd.yaml"
        } else {
            visible_file(name, source)
        }
    }
}

/// A direct read must use the same directory policy as a listing.
pub(crate) async fn package_file_visible(
    state: &AppState,
    target: &Prpa,
    package: &MultibuildName,
    name: &str,
    source: bool,
) -> Result<bool, ApiError> {
    if source || !visible_file(name, false) {
        return Ok(source);
    }
    let files = super::reads(state)?.list_binaries(target, package).await?;
    Ok(package_filter(false, &files)(name))
}

/// Hide source and debug artifacts when the caller cannot read the producing sources.
pub(crate) fn visible_file(name: &str, source_access: bool) -> bool {
    if source_access {
        return true;
    }
    let name = name
        .strip_suffix(".asc")
        .or_else(|| name.strip_suffix(".sig"))
        .unwrap_or(name);
    if let Some(stem) = name.strip_suffix(".rpm") {
        return !(stem.ends_with(".src")
            || stem.ends_with(".nosrc")
            || stem.ends_with("-debuginfo")
            || stem.ends_with("-debugsource")
            || stem.contains("-debuginfo-")
            || stem.contains("-debugsource-"));
    }
    !debian_source_or_debug(name)
}

fn debian_source_or_debug(name: &str) -> bool {
    // Unlike bs_repserver's filtersources, this also works without a sibling .dsc/.sdeb.
    if matches!(
        name.rsplit_once('.').map(|(_, ext)| ext),
        Some("ddeb" | "dsc" | "sdeb" | "changes" | "buildinfo")
    ) || name.ends_with(".diff.gz")
    {
        return true;
    }
    let Some((stem, "" | ".gz" | ".bz2" | ".lzma" | ".xz" | ".zst")) = name.rsplit_once(".tar")
    else {
        return false;
    };
    // Arch package names can themselves contain ".orig-" and "x86_64".
    if stem.ends_with(".pkg") {
        return false;
    }
    if stem.ends_with(".orig") || stem.ends_with(".debian") || stem.contains(".orig-") {
        return true;
    }
    // Native Debian sources have no .orig or .debian marker: package_version.tar.*.
    stem.split_once('_').is_some_and(|(package, version)| {
        !package.is_empty()
            && package.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
            })
            && version.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'~'))
    })
}

fn distinct_sources(packages: &[MultibuildName]) -> impl Iterator<Item = (&MultibuildName, &str)> {
    let mut seen = HashSet::new();
    packages.iter().filter_map(move |package| {
        let source = source_name(package);
        seen.insert(source).then_some((package, source))
    })
}

pub(crate) struct PackageDenial<'a> {
    pub(crate) package: &'a MultibuildName,
    pub(crate) denial: Denial,
}

/// Check each source once, retaining the first requested flavor for error reporting.
pub(crate) async fn authorize_package_commands<'a>(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    packages: &'a [MultibuildName],
) -> Result<(), PackageDenial<'a>> {
    for (package, source) in distinct_sources(packages) {
        let source = source.parse().map_err(|_| PackageDenial {
            package,
            denial: Denial::Forbidden,
        })?;
        let _authorized = state
            .authz
            .package(subject, project, &source)
            .await
            .and_then(|scope| scope.modify(LockMode::Enforce))
            .map_err(|denial| PackageDenial {
                package,
                // Do not disclose existence or lock state to a non-maintainer.
                denial: match denial {
                    Denial::UnknownPackage { .. } | Denial::Locked => Denial::Forbidden,
                    other => other,
                },
            })?;
    }
    Ok(())
}

pub(crate) async fn log(
    state: &AppState,
    subject: &Subject,
    prpa: &Prpa,
    source: &PackageName,
) -> Result<(), Denial> {
    let scope = state.authz.package(subject, prpa.project(), source).await?;
    scope.source_access()?;
    scope
        .project()
        .download_binaries(Some(prpa.repository()), Some(prpa.arch()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_alias_preserves_a_colliding_flat_name_and_the_suffix() {
        let path: LayerPath = format!("images/{}.wic.zst", "镜".repeat(80))
            .parse()
            .expect("valid deploy path");
        let unsuffixed = yocto_artifact_name(&path, &mut HashSet::new()).expect("nested alias");
        let flat: LayerPath = unsuffixed.as_str().parse().expect("valid flat deploy path");
        let mut used = HashSet::from([flat.as_str().to_owned()]);
        let alias = yocto_artifact_name(&path, &mut used).expect("disambiguated alias");
        assert_eq!(
            yocto_artifact_name(&flat, &mut used).expect("flat name"),
            unsuffixed
        );
        assert_ne!(alias, unsuffixed);
        assert!(alias.as_str().len() <= 255);
        assert!(alias.as_str().ends_with(".wic.zst"));
        assert!(!alias.as_str().contains('/'));
    }

    #[test]
    fn command_checks_keep_the_first_flavor_per_source_in_request_order() {
        let packages = ["pkg:debug", "other", "pkg", "pkg:release", "other:debug"]
            .map(|name| name.parse().expect("multibuild name"));
        let checks: Vec<_> = distinct_sources(&packages)
            .map(|(package, source)| (package.as_str(), source))
            .collect();
        assert_eq!(checks, [("pkg:debug", "pkg"), ("other", "other")]);
    }

    #[test]
    fn flavors_share_policy_but_generated_packages_keep_their_names() {
        for (name, source) in [
            ("app:debug", "app"),
            ("_product:demo", "_product:demo"),
            ("_patchinfo:42", "_patchinfo:42"),
        ] {
            let package = name.parse().expect("multibuild name");
            assert_eq!(source_package(&package).expect("source").as_str(), source);
        }
    }
}
