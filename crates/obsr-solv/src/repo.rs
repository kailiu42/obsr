use std::path::Path;

use obsr_solv_sys::{Dependencies, DependencyKind, PackageId, PackageInput};

use crate::{DepId, DistType, Pool, depparse};

/// Path and caller-assigned identity of one binary in a repository directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinRef<'path> {
    /// Repository-relative artifact path.
    pub path: &'path Path,
    /// Storage identity; reuse requires both this identity and the path to match.
    pub id: &'path str,
}

/// Package fields exchanged with the OBS repository and scheduler.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BinaryInfo {
    /// Binary package name.
    pub name: String,
    /// Architecture as recorded in the package header.
    pub arch: String,
    /// Upstream version without epoch or release.
    pub version: String,
    /// Version epoch, when present and nonzero.
    pub epoch: Option<String>,
    /// Distribution packaging release.
    pub release: Option<String>,
    /// Source package, if known.
    pub source: Option<String>,
    /// Repository-relative binary file path.
    pub path: Option<String>,
    /// Repository-assigned binary identity.
    pub id: Option<String>,
    /// Hexadecimal header MD5.
    pub hdrmd5: Option<String>,
    /// Full package checksum as `algorithm:hex`.
    pub checksum: Option<String>,
    /// Header checksum as `algorithm:hex`.
    pub hdrid: Option<String>,
    /// Debian multiarch value.
    pub multiarch: Option<String>,
    /// OBS annotation.
    pub annotation: Option<String>,
    /// Capabilities provided by the package.
    pub provides: Vec<String>,
    /// Required capabilities.
    pub requires: Vec<String>,
    /// Incompatible capabilities.
    pub conflicts: Vec<String>,
    /// Capabilities this package replaces.
    pub obsoletes: Vec<String>,
    /// Recommended capabilities.
    pub recommends: Vec<String>,
    /// Suggested capabilities.
    pub suggests: Vec<String>,
    /// Capabilities that induce this package's installation.
    pub supplements: Vec<String>,
    /// Capabilities that this package enhances.
    pub enhances: Vec<String>,
}

/// A repository or dependency index operation could not be completed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SolvError {
    /// libsolv rejected metadata or could not perform the operation.
    #[error(transparent)]
    Native(#[from] obsr_solv_sys::Error),
    /// The repository is not in this pool.
    #[error("repository does not belong to this pool or is no longer present")]
    UnknownRepo,
    /// Feature outside the supported scheduling model.
    #[error("unsupported repository feature: {0}")]
    Unsupported(&'static str),
    /// Artifact paths must reference a relative path within the repository.
    #[error("invalid repository artifact path {0:?}")]
    ArtifactPath(std::path::PathBuf),
    /// Serialization succeeded, but the destination failed.
    #[error("writing solv data: {0}")]
    Write(#[source] std::io::Error),
}

/// Verifies an APK v2 file's data member and consumes its expanded bytes from the budget.
///
/// This checks the control manifest's SHA-256 and gzip integrity, not signature authenticity.
///
/// # Errors
/// Returns an error for unreadable or malformed files, checksum mismatches, and exhausted budgets.
pub fn validate_apk_v2_data(path: &Path, budget: &mut u64) -> Result<(), SolvError> {
    Ok(obsr_solv_sys::validate_apk_v2_data(path, budget)?)
}

pub(super) const BIN_COOKIE: &str = "buildservice repo 1.1";

pub(super) fn location_dist(location: &str) -> Result<Option<DistType>, SolvError> {
    // Libsolv can serialize a root-relative location with an explicit "." directory.
    package_dist(Path::new(location.strip_prefix("./").unwrap_or(location)))
}

pub(super) fn package_dist(path: &Path) -> Result<Option<DistType>, SolvError> {
    use std::path::Component;
    if path.as_os_str().is_empty()
        || !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(SolvError::ArtifactPath(path.into()));
    }
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| SolvError::ArtifactPath(path.into()))?;
    if name.ends_with(".obsbinlnk") {
        return Err(SolvError::Unsupported("OBS binary links"));
    }
    let dist = if [".src.rpm", ".nosrc.rpm", ".patch.rpm"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        None
    } else if name.ends_with(".rpm") {
        Some(DistType::Rpm)
    } else if name.ends_with(".deb") {
        Some(DistType::Deb)
    } else if name.ends_with(".apk") {
        Some(DistType::Apk)
    } else if [".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        Some(DistType::Arch)
    } else {
        None
    };
    Ok(dist)
}

fn evr(info: &BinaryInfo) -> String {
    let mut value = String::new();
    if let Some(epoch) = &info.epoch {
        value.push_str(epoch);
        value.push(':');
    }
    value.push_str(&info.version);
    if let Some(release) = &info.release {
        value.push('-');
        value.push_str(release);
    }
    value
}

pub(super) fn add_data(
    pool: &mut obsr_solv_sys::Pool,
    repo: obsr_solv_sys::RepoId,
    info: &BinaryInfo,
) -> Result<PackageId, SolvError> {
    let mut parse = |values: &[String]| -> Result<Vec<DepId>, SolvError> {
        values
            .iter()
            .map(|value| {
                Ok(match pool.parse_dependency(value) {
                    Err(obsr_solv_sys::Error::InvalidDependencyText) => {
                        depparse::bad_dependency(pool, value)?
                    }
                    result => result?,
                })
            })
            .collect()
    };
    let provides = parse(&info.provides)?;
    let requires = parse(&info.requires)?;
    let conflicts = parse(&info.conflicts)?;
    let obsoletes = parse(&info.obsoletes)?;
    let recommends = parse(&info.recommends)?;
    let supplements = parse(&info.supplements)?;
    let suggests = parse(&info.suggests)?;
    let enhances = parse(&info.enhances)?;
    Ok(pool.add_package(
        repo,
        &PackageInput {
            name: &info.name,
            evr: &evr(info),
            arch: &info.arch,
            source: info.source.as_deref(),
            location: info.path.as_deref(),
            build_id: info.id.as_deref(),
            header_md5: info.hdrmd5.as_deref(),
            checksum: info.checksum.as_deref(),
            header_id: info.hdrid.as_deref(),
            multiarch: info.multiarch.as_deref(),
            annotation: info.annotation.as_deref(),
            modules: &[],
            dependencies: Dependencies {
                provides: &provides,
                requires: &requires,
                conflicts: &conflicts,
                obsoletes: &obsoletes,
                recommends: &recommends,
                supplements: &supplements,
                suggests: &suggests,
                enhances: &enhances,
            },
        },
    )?)
}

pub(super) struct PackageData {
    pub name_id: DepId,
    pub evr_id: DepId,
    pub fields: BinaryInfo,
    pub dependencies: Dependencies<Vec<DepId>>,
}

pub(super) fn snapshot(pool: &Pool, id: PackageId) -> PackageData {
    let pkg = pool.native.package(id).expect("enumerated live package");
    let name_id = pkg.name_id();
    let evr_id = pkg.evr_id();
    let evr = pkg.evr();
    let (epoch, version) = evr
        .split_once(':')
        .filter(|(epoch, v)| {
            !epoch.is_empty() && !v.is_empty() && epoch.bytes().all(|c| c.is_ascii_digit())
        })
        .map_or((None, evr), |(epoch, v)| (Some(epoch.to_owned()), v));
    let (version, release) = version
        .rsplit_once('-')
        .map_or((version, None), |(v, r)| (v, Some(r.to_owned())));
    let fields = BinaryInfo {
        name: pkg.name().to_owned(),
        arch: pkg.arch().to_owned(),
        version: version.to_owned(),
        epoch,
        release,
        multiarch: pkg.multiarch().map(str::to_owned),
        annotation: pkg.annotation().map(str::to_owned),
        ..BinaryInfo::default()
    };
    let deps = |kind| pkg.dependencies(kind).collect::<Vec<_>>();
    let dependencies = Dependencies {
        provides: deps(DependencyKind::Provides),
        requires: deps(DependencyKind::Requires),
        conflicts: deps(DependencyKind::Conflicts),
        obsoletes: deps(DependencyKind::Obsoletes),
        recommends: deps(DependencyKind::Recommends),
        supplements: deps(DependencyKind::Supplements),
        suggests: deps(DependencyKind::Suggests),
        enhances: deps(DependencyKind::Enhances),
    };
    PackageData {
        name_id,
        evr_id,
        fields,
        dependencies,
    }
}

pub(super) fn export(pool: &obsr_solv_sys::Pool, id: PackageId, data: &PackageData) -> BinaryInfo {
    let pkg = pool
        .package(id)
        .expect("live package retained during borrow");
    let mut fields = data.fields.clone();
    fields.source = pkg.source().map(str::to_owned);
    fields.path = pkg.location();
    fields.id = pkg.build_id().map(str::to_owned);
    fields.hdrmd5 = pkg.header_md5();
    fields.checksum = pkg.checksum();
    fields.hdrid = pkg.header_id();
    let dependencies = &data.dependencies;
    let strings = |ids: &[DepId], requires: bool| -> Vec<String> {
        let mut output = Vec::with_capacity(ids.len());
        for id in ids.iter().copied().take_while(|id| !id.is_file_marker()) {
            if requires && id.is_prereq_marker() {
                continue;
            }
            let dep = pool
                .dependency_string(id)
                .expect("dependency belongs to this pool");
            if !requires || !dep.starts_with("rpmlib(") {
                output.push(dep);
            }
        }
        output
    };
    fields.provides = strings(&dependencies.provides, false);
    fields.requires = strings(&dependencies.requires, true);
    fields.conflicts = strings(&dependencies.conflicts, false);
    fields.obsoletes = strings(&dependencies.obsoletes, false);
    fields.recommends = strings(&dependencies.recommends, false);
    fields.supplements = strings(&dependencies.supplements, false);
    fields.suggests = strings(&dependencies.suggests, false);
    fields.enhances = strings(&dependencies.enhances, false);
    fields
}
