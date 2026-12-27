//! Build access checks and source package resolution.

use std::collections::HashSet;

use obsr_db::{build::binaries::Binary, yocto::results::unit_artifacts};
use obsr_model::types::{FileName, MultibuildName, PackageName, ProjectName, Prpa};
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
    pub(crate) mtime: OffsetDateTime,
}

/// List committed, flat build filenames for an exact composition unit.
/// `None` denotes a non-composition target, not an empty unit result.
pub(crate) async fn yocto_package_files(
    state: &AppState,
    principal: &Principal,
    target: &Prpa,
    package: &MultibuildName,
) -> Result<Option<Vec<YoctoBinary>>, ApiError> {
    let Some(latest) = super::yocto::latest_success(state, principal, target, package).await?
    else {
        return Ok(None);
    };
    let subject = state.authz.subject(principal).await?;
    let scope = state.authz.project(&subject, target.project()).await?;
    if scope.id() != latest.selection.project_id {
        return Err(ApiError::missing());
    }
    scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
    let Some(result) = latest.result else {
        return Ok(Some(Vec::new()));
    };
    let mtime = result.provenance.ok_or_else(ApiError::missing)?.finished_at;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let artifacts = unit_artifacts(&mut conn, result.job, package)
        .await
        .map_err(ApiError::internal)?;
    Ok(Some(
        artifacts
            .into_iter()
            .filter_map(|artifact| {
                // Build URLs address a single filename, not an imported directory.
                // Do not create basename aliases for nested artifacts.
                Some(YoctoBinary {
                    filename: artifact.path.try_into().ok()?,
                    size: artifact.size,
                    mtime,
                })
            })
            .collect(),
    ))
}

/// OBS filtersources applies the Debian allowlist to the whole directory,
/// before narrowing it to a requested filename or cpio member set.
pub(crate) fn package_filter(source: bool, files: &[Binary]) -> impl Fn(&str) -> bool + use<> {
    let debian = !source
        && files.iter().any(|row| {
            let name = row.file.filename.as_str();
            name.ends_with(".dsc") || name.ends_with(".sdeb")
        });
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
