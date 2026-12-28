mod debian;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::xml::BuildInfo;
use obsr_proto::dataplane::validate_result_name;
use obsr_proto::worker::v1::JobOutcome;
use obsr_storage_client::v1::MAX_RESULT_FILES;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, open, openat, openat2,
    readlinkat, renameat, statat,
};
use rustix::io::Errno;

use super::{
    BuildDrain, BuildResult, VmType,
    pesign::non_rpm_package,
    process,
    result_metadata::{Metadata, ObsStatistics},
    telemetry::Samples,
    vm,
};
use crate::slot::DrainCause;

const RESULT_DIR: &str = ".build.packages";
pub(crate) const STAGED_RESULTS: &str = ".results";
const GENERATED: &CStr = c"_generated_buildreqs";
const MARKER: &CStr = c"same_result_marker";
const BUILDENV: &CStr = c"_buildenv";
const STATISTICS: &CStr = c"_statistics";
const GENERATED_MAX_BYTES: u64 = 100_000;
const STATISTICS_MAX_BYTES: u64 = 16 * 1024;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const CONFINED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

pub(crate) async fn collect(
    root: &Path,
    vm: VmType,
    layout: Layout,
    metadata: Metadata<'_>,
    code: Option<i32>,
    package_error: bool,
    samples: Samples,
) -> Result<BuildResult> {
    collect_inner(
        root,
        vm,
        Collection::Normal(layout),
        metadata.info,
        Some(metadata),
        (code, package_error),
        samples,
    )
    .await
}

/// Collects a pesign follow-up only if it produced exactly the expected RPM basenames.
///
/// # Errors
///
/// Returns an error if collection cannot be supervised or a result diagnostic cannot be written.
pub(crate) async fn collect_pesign(
    root: &Path,
    vm: VmType,
    metadata: Metadata<'_>,
    code: Option<i32>,
    package_error: bool,
    samples: Samples,
    expected_rpms: BTreeSet<String>,
) -> Result<BuildResult> {
    collect_inner(
        root,
        vm,
        Collection::Pesign(expected_rpms),
        metadata.info,
        Some(metadata),
        (code, package_error),
        samples,
    )
    .await
}

pub(crate) async fn collect_pod(
    root: &Path,
    layout: Layout,
    info: &BuildInfo,
    code: Option<i32>,
    package_error: bool,
    samples: Samples,
) -> Result<BuildResult> {
    collect_inner(
        root,
        VmType::Kube,
        Collection::Normal(layout),
        info,
        None,
        (code, package_error),
        samples,
    )
    .await
}

enum Collection {
    Normal(Layout),
    Pesign(BTreeSet<String>),
}

async fn collect_inner(
    root: &Path,
    vm: VmType,
    collection: Collection,
    info: &BuildInfo,
    metadata: Option<Metadata<'_>>,
    (code, package_error): (Option<i32>, bool),
    samples: Samples,
) -> Result<BuildResult> {
    let counter_sync = matches!(collection, Collection::Normal(_))
        && info.reason.as_deref() == Some("rebuild counter sync");
    let mut result = exit_result(code, package_error);
    if counter_sync && result.outcome == JobOutcome::Unchanged {
        result.outcome = JobOutcome::Succeeded;
    }
    if matches!(code, Some(3 | 4)) {
        return Ok(attach_telemetry(root, vm, result, samples, &ObsStatistics::default()).await);
    }
    let expected = info
        .genbuildreqs
        .as_ref()
        .and_then(|md5| u128::from_str_radix(md5.as_str(), 16).ok());
    let (layout, pesign_rpms) = match collection {
        Collection::Normal(layout) => (layout, None),
        Collection::Pesign(expected_rpms) => (Layout::Rpm, Some(expected_rpms)),
    };
    let mount = vm::build_root(root);
    let collected = tokio::task::spawn_blocking(move || {
        collect_files(
            &mount,
            layout,
            expected,
            counter_sync,
            vm,
            result,
            pesign_rpms.as_ref(),
        )
    })
    .await?;
    let verified = async {
        let Collected {
            mut result,
            dsc_sources,
            mut stats,
        } = collected?;
        if result.outcome == JobOutcome::Succeeded && layout.is_debian() {
            debian::verify(&result.files, &dsc_sources).await?;
        }
        if let Some(metadata) = metadata {
            metadata.write(root, &mut result, &mut stats).await?;
        }
        Ok::<_, anyhow::Error>((result, stats))
    }
    .await;
    let (result, stats) = match verified {
        Ok(collected) => collected,
        Err(error) => {
            process::note(root, &format!("invalid build results: {error:#}")).await?;
            // Invalid layout and output are job errors. A failed disk operation
            // rather than an invalid file is a host error.
            let host = error.downcast_ref::<std::io::Error>().is_some()
                || error.downcast_ref::<Errno>().is_some();
            (
                BuildResult::empty(if host {
                    JobOutcome::Badhost
                } else {
                    JobOutcome::Failed
                }),
                ObsStatistics::default(),
            )
        }
    };
    Ok(attach_telemetry(root, vm, result, samples, &stats).await)
}

async fn attach_telemetry(
    root: &Path,
    vm: VmType,
    mut result: BuildResult,
    mut samples: Samples,
    stats: &ObsStatistics,
) -> BuildResult {
    if matches!(
        result.outcome,
        JobOutcome::Succeeded | JobOutcome::Unchanged | JobOutcome::Failed
    ) {
        if matches!(vm, VmType::Podman | VmType::Kube) {
            samples.finish_disk(&vm::build_root(root)).await;
        }
        result.telemetry = Some(samples.finish(stats));
    }
    result
}

fn exit_result(code: Option<i32>, package_error: bool) -> BuildResult {
    let outcome = match code {
        Some(0) => JobOutcome::Succeeded,
        Some(2) => JobOutcome::Unchanged,
        Some(3 | 4) if !package_error => JobOutcome::Badhost,
        _ => JobOutcome::Failed,
    };
    BuildResult {
        drain: (code == Some(4))
            .then(|| BuildDrain::RetainRoot(DrainCause::new("obs_build_exit_4"))),
        ..BuildResult::empty(outcome)
    }
}

/// Result directories and primary package format for the selected build.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Layout {
    Rpm,
    NativeDeb,
    Debbuild,
    Arch,
    Apk,
}

impl Layout {
    pub(super) fn for_recipe(kind: RecipeType, engine: Option<&[u8]>) -> Self {
        match kind {
            RecipeType::Dsc => Self::NativeDeb,
            RecipeType::Spec if engine == Some(b"debbuild") => Self::Debbuild,
            RecipeType::Arch => Self::Arch,
            RecipeType::Apk => Self::Apk,
            _ => Self::Rpm,
        }
    }

    fn is_debian(self) -> bool {
        matches!(self, Self::NativeDeb | Self::Debbuild)
    }

    fn is_primary(self, name: &str) -> bool {
        match self {
            Self::Rpm => name.ends_with(".rpm"),
            Self::NativeDeb | Self::Debbuild => name.ends_with(".deb"),
            Self::Arch => obsr_builder::core::is_arch_binary(name),
            Self::Apk => name.ends_with(".apk"),
        }
    }

    fn collect(self, dir: &OwnedFd, staged: &mut Stage) -> Result<()> {
        match self {
            Self::Rpm => {
                if let Some(rpms) = child_dir(dir, c"RPMS")? {
                    staged.add_subdirs(&rpms)?;
                }
                staged.add_named_dir(dir, c"SRPMS", Origin::Packages)?;
            }
            Self::NativeDeb => staged.add_named_dir(dir, c"DEBS", Origin::NativeDeb(dir))?,
            Self::Debbuild => {
                if let Some(debs) = child_dir(dir, c"DEBS")? {
                    staged.add_subdirs(&debs)?;
                }
                staged.add_named_dir(dir, c"SDEBS", Origin::Other)?;
            }
            Self::Arch => staged.add_named_dir(dir, c"ARCHPKGS", Origin::Packages)?,
            Self::Apk => staged.add_apks(dir)?,
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Collected {
    result: BuildResult,
    dsc_sources: BTreeSet<String>,
    stats: ObsStatistics,
}

fn collect_files(
    mount: &Path,
    layout: Layout,
    expected: Option<u128>,
    counter_sync: bool,
    vm: VmType,
    mut result: BuildResult,
    pesign_rpms: Option<&BTreeSet<String>>,
) -> Result<Collected> {
    if pesign_rpms.is_some() {
        reject_pesign_unchanged(result.outcome)?;
    }
    let Some(dir) = result_dir(mount)? else {
        ensure!(
            result.outcome != JobOutcome::Succeeded,
            "obs-build produced no result directory"
        );
        return Ok(Collected {
            result,
            dsc_sources: BTreeSet::new(),
            stats: ObsStatistics::default(),
        });
    };
    // obs-build's APK recipe does not generate an unchanged marker.
    if result.outcome == JobOutcome::Succeeded
        && !counter_sync
        && !matches!(layout, Layout::Apk)
        && regular(&dir, MARKER)?
    {
        result.outcome = JobOutcome::Unchanged;
        if pesign_rpms.is_some() {
            reject_pesign_unchanged(result.outcome)?;
        }
    }

    let other = child_dir(&dir, c"OTHER")?;
    let generated = if let Some(other) = &other {
        generated_requirements(other, expected)?
    } else {
        None
    };
    if generated == Some(true) {
        ensure!(
            pesign_rpms.is_none(),
            "pesign follow-up cannot publish generated build requirements"
        );
        result.outcome = JobOutcome::Genbuildreqs;
    }
    if let Some(expected_rpms) = pesign_rpms
        && result.outcome == JobOutcome::Succeeded
    {
        validate_pesign_artifacts(&dir, expected_rpms)?;
    }

    let mut staged = Stage::new(
        mount.parent().context("build root has no slot directory")?,
        layout,
        pesign_rpms.is_some(),
    )?;
    if let Some(other) = &other
        && generated.is_some()
        && result.outcome != JobOutcome::Unchanged
        && (pesign_rpms.is_none() || result.outcome == JobOutcome::Succeeded)
    {
        staged.add_auxiliary(other, GENERATED)?;
    }
    match result.outcome {
        JobOutcome::Succeeded => {
            if matches!(layout, Layout::Apk) {
                // Keep the metadata checks, but do not stage arbitrary files
                // from the topdir or OTHER (e.g. abuild keys or indexes).
                for metadata_dir in std::iter::once(&dir).chain(other.as_ref()) {
                    regular(metadata_dir, BUILDENV)?;
                    regular(metadata_dir, STATISTICS)?;
                }
                layout.collect(&dir, &mut staged)?;
            } else {
                staged.add_files(&dir, Origin::Topdir)?;
                layout.collect(&dir, &mut staged)?;
                if let Some(other) = &other {
                    staged.add_files(other, Origin::Other)?;
                }
            }
            if let Some(expected_rpms) = pesign_rpms {
                ensure!(
                    staged
                        .files
                        .keys()
                        .filter(|name| name.ends_with(".rpm"))
                        .eq(expected_rpms),
                    "pesign RPMs do not match the published result layout"
                );
            }
            ensure!(
                staged.primary,
                "obs-build produced no primary package for {layout:?}"
            );
        }
        JobOutcome::Unchanged => {
            if let Some(other) = &other {
                regular(other, BUILDENV)?;
                regular(other, STATISTICS)?;
            }
        }
        _ => {}
    }
    let stats = match (&other, result.outcome) {
        (Some(other), JobOutcome::Succeeded | JobOutcome::Unchanged) => read_statistics(other)?,
        // Timings can still be useful on failed container builds, but a missing
        // or unusable optional file must not change an already failed outcome.
        (Some(other), JobOutcome::Failed) if matches!(vm, VmType::Podman | VmType::Kube) => {
            read_statistics(other).ok().flatten()
        }
        _ => None,
    };
    result.files = staged.files;
    Ok(Collected {
        result,
        dsc_sources: staged.dsc_sources,
        stats: stats.map_or_else(ObsStatistics::default, |text| {
            ObsStatistics::parse(&text, vm)
        }),
    })
}

fn reject_pesign_unchanged(outcome: JobOutcome) -> Result<()> {
    ensure!(
        outcome != JobOutcome::Unchanged,
        "pesign follow-up must produce new results, not report unchanged"
    );
    Ok(())
}

fn validate_pesign_artifacts(topdir: &OwnedFd, expected: &BTreeSet<String>) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut dirs = vec![Dir::read_from(topdir)?];
    loop {
        let top_level = dirs.len() == 1;
        let Some(dir) = dirs.last_mut() else { break };
        let Some(entry) = dir.next().transpose()? else {
            dirs.pop();
            continue;
        };
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let bytes = name.to_bytes();
        ensure!(
            ![b".spec".as_slice(), b".rsasign", b".rsasign.sig"]
                .iter()
                .any(|suffix| bytes.ends_with(suffix)),
            "pesign follow-up produced a spec or signing sidecar: {name:?}"
        );
        ensure!(
            !non_rpm_package(bytes),
            "pesign follow-up produced a non-RPM package: {name:?}"
        );
        let fd = dir.fd()?;
        let Some(meta) = metadata(fd, name)? else {
            continue;
        };
        let kind = FileType::from_raw_mode(meta.st_mode);
        if bytes.ends_with(b".rpm") {
            let name = name.to_str().context("pesign RPM basename is not UTF-8")?;
            ensure!(kind.is_file(), "non-regular pesign RPM {name}");
            let expected_name = expected
                .get(name)
                .with_context(|| format!("unexpected pesign RPM {name}"))?;
            ensure!(
                seen.insert(expected_name.as_str()),
                "duplicate pesign RPM {name}"
            );
        } else if kind.is_dir() {
            // In non-exporting VMs .build.packages points to the full RPM
            // topdir, where these directories hold inputs and build work.
            if top_level && [c"SOURCES", c"SPECS", c"BUILD", c"BUILDROOT"].contains(&name) {
                continue;
            }
            if let Some(child) = child_dir(fd, name)? {
                dirs.push(Dir::new(child)?);
            }
        }
    }
    if let Some(missing) = expected.iter().find(|name| !seen.contains(name.as_str())) {
        bail!("missing pesign RPM {missing}");
    }
    Ok(())
}

fn result_dir(mount: &Path) -> Result<Option<OwnedFd>> {
    let base = open(mount, DIR_FLAGS, Mode::empty()).context("opening executed build root")?;
    let metadata = match statat(&base, RESULT_DIR, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(metadata) => metadata,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).context("reading obs-build results directory"),
    };
    let target;
    let path = match FileType::from_raw_mode(metadata.st_mode) {
        FileType::Directory => Path::new(RESULT_DIR),
        FileType::Symlink => {
            // obs-build can point .build.packages at its topdir inside the build root.
            target = readlinkat(&base, RESULT_DIR, Vec::new())
                .context("reading obs-build topdir link")?;
            let path = Path::new(OsStr::from_bytes(target.to_bytes()));
            ensure!(
                !path.as_os_str().is_empty()
                    && path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "result directory link escapes the build root"
            );
            path
        }
        _ => bail!("result path is not a directory"),
    };
    match openat2(&base, path, DIR_FLAGS, Mode::empty(), CONFINED) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => bail!("unsafe result directory"),
        Err(error) => Err(error).context("opening obs-build topdir"),
    }
}

fn child_dir(dir: impl AsFd, name: &CStr) -> Result<Option<OwnedFd>> {
    match openat2(dir, name, DIR_FLAGS, Mode::empty(), CONFINED) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => {
            bail!("unsafe result directory {name:?}")
        }
        Err(error) => Err(error).with_context(|| format!("opening result directory {name:?}")),
    }
}

fn metadata(dir: impl AsFd, name: &CStr) -> Result<Option<Stat>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(meta) => Ok(Some(meta)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspecting result {name:?}")),
    }
}

fn regular(dir: &OwnedFd, name: &CStr) -> Result<bool> {
    let Some(meta) = metadata(dir, name)? else {
        return Ok(false);
    };
    ensure!(
        meta.st_nlink == 1 && FileType::from_raw_mode(meta.st_mode).is_file(),
        "unsafe result {name:?}"
    );
    Ok(true)
}

fn read_statistics(dir: &OwnedFd) -> Result<Option<String>> {
    if !regular(dir, STATISTICS)? {
        return Ok(None);
    }
    let fd = openat2(dir, STATISTICS, FILE_FLAGS, Mode::empty(), CONFINED)?;
    let meta = fstat(&fd)?;
    ensure!(
        meta.st_nlink == 1 && FileType::from_raw_mode(meta.st_mode).is_file(),
        "unsafe guest statistics file"
    );
    let size = u64::try_from(meta.st_size)?;
    if size > STATISTICS_MAX_BYTES {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    File::from(fd)
        .take(STATISTICS_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > STATISTICS_MAX_BYTES {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

fn generated_requirements(dir: &OwnedFd, expected: Option<u128>) -> Result<Option<bool>> {
    if !regular(dir, GENERATED)? {
        return Ok(None);
    }
    let fd = openat2(dir, GENERATED, FILE_FLAGS, Mode::empty(), CONFINED)?;
    let meta = fstat(&fd)?;
    ensure!(
        meta.st_nlink == 1 && FileType::from_raw_mode(meta.st_mode).is_file(),
        "unsafe generated build requirements"
    );
    let size = u64::try_from(meta.st_size)?;
    ensure!(
        size <= GENERATED_MAX_BYTES,
        "generated build requirements exceed 100000 bytes"
    );
    let mut contents = Vec::with_capacity(size as usize);
    File::from(fd)
        .take(GENERATED_MAX_BYTES + 1)
        .read_to_end(&mut contents)?;
    ensure!(
        contents.len() as u64 <= GENERATED_MAX_BYTES,
        "generated build requirements exceed 100000 bytes"
    );
    ensure!(
        contents
            .iter()
            .all(|&byte| matches!(byte, b'\n' | b' '..=b'~')),
        "generated build requirements contain non-printable bytes"
    );
    let hash: [u8; 16] = Md5::digest(contents).into();
    Ok(Some(expected != Some(u128::from_be_bytes(hash))))
}

#[derive(Clone, Copy)]
enum Origin<'a> {
    Topdir,
    Other,
    Packages,
    NativeDeb(&'a OwnedFd),
}

struct Stage {
    dir: OwnedFd,
    path: PathBuf,
    layout: Layout,
    pesign: bool,
    files: BTreeMap<String, PathBuf>,
    dsc_sources: BTreeSet<String>,
    primary: bool,
}

impl Stage {
    fn new(root: &Path, layout: Layout, pesign: bool) -> Result<Self> {
        let path = root.join(STAGED_RESULTS);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = open(&path, DIR_FLAGS, Mode::empty())?;
        Ok(Self {
            dir,
            path,
            layout,
            pesign,
            files: BTreeMap::new(),
            dsc_sources: BTreeSet::new(),
            primary: false,
        })
    }

    fn add(
        &mut self,
        from: &OwnedFd,
        basename: &CStr,
        meta: &Stat,
        origin: Origin<'_>,
    ) -> Result<()> {
        let name = basename
            .to_str()
            .context("build result basename is not UTF-8")?;
        validate_result_name(name)?;
        ensure!(
            !matches!(name, "logfile" | "meta"),
            "reserved build result basename {name}"
        );
        ensure!(
            !(name.ends_with(".sig") || name.ends_with(".asc"))
                || self.layout.is_debian() && upstream_signature(name),
            "reserved build result signature {name}"
        );
        if self.files.contains_key(name) {
            // DEBS is flat and visited after the topdir, before OTHER.
            // dpkg-source leaves an upstream tarball in the topdir; obs-build
            // also links the original from its source directory into DEBS.
            if let Origin::NativeDeb(topdir) = origin
                && upstream_tarball(name)
            {
                let source = open_source_link(topdir, from, basename, meta)?;
                self.check_source_copy(basename, meta, source)?;
                self.dsc_sources.insert(name.to_owned());
                return Ok(());
            }
            bail!("duplicate build result basename {name}");
        }
        ensure!(
            self.files.len() < MAX_RESULT_FILES - 4,
            "too many result artifacts"
        );

        ensure!(
            FileType::from_raw_mode(meta.st_mode).is_file(),
            "non-regular build result {name}"
        );
        // The Leap repackage spec copies debug and excluded RPMs to OTHER.
        let primary = (self.pesign || matches!(origin, Origin::Packages | Origin::NativeDeb(_)))
            && self.layout.is_primary(name);
        ensure!(!primary || meta.st_size > 0, "empty primary package {name}");
        match (meta.st_nlink, origin) {
            (1, _) => {
                // Move out of the guest tree without copying ordinary package data.
                renameat(from, basename, &self.dir, basename)?;
            }
            (2, Origin::NativeDeb(topdir))
                if !primary
                    && ![".ddeb", ".changes", ".buildinfo"]
                        .iter()
                        .any(|&suffix| name.ends_with(suffix)) =>
            {
                let source = open_source_link(topdir, from, basename, meta)?;
                self.copy_source_link(basename, meta, source)?;
                self.dsc_sources.insert(name.to_owned());
            }
            _ => bail!("unsafe hardlink on build result {name}"),
        }
        ensure!(regular(&self.dir, basename)?, "unsafe staged result {name}");
        if primary && matches!(self.layout, Layout::Apk) {
            check_apk_magic(&self.dir, basename)?;
        }
        self.primary |= primary;
        self.files.insert(name.to_owned(), self.path.join(name));
        Ok(())
    }

    fn add_auxiliary(&mut self, dir: &OwnedFd, name: &CStr) -> Result<()> {
        if let Some(meta) = metadata(dir, name)? {
            self.add(dir, name, &meta, Origin::Other)?;
        }
        Ok(())
    }

    fn add_files(&mut self, dir: &OwnedFd, origin: Origin<'_>) -> Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if [MARKER, GENERATED, c".kiwitree", c".", c".."].contains(&name) {
                continue;
            }
            let Some(meta) = metadata(dir, name)? else {
                continue;
            };
            let kind = FileType::from_raw_mode(meta.st_mode);
            if [BUILDENV, STATISTICS].contains(&name) {
                ensure!(
                    meta.st_nlink == 1 && kind.is_file(),
                    "unsafe result {name:?}"
                );
                continue;
            }
            if kind.is_dir() {
                continue;
            }
            // debbuild's own compatibility alias is not a result artifact.
            if matches!(self.layout, Layout::Debbuild)
                && matches!(origin, Origin::Topdir)
                && kind == FileType::Symlink
                && name == c"SPECS"
                && readlinkat(dir, name, Vec::new())?.as_c_str() == c"SOURCES"
            {
                continue;
            }
            self.add(dir, name, &meta, origin)?;
        }
        Ok(())
    }

    fn add_named_dir(&mut self, dir: &OwnedFd, name: &CStr, origin: Origin<'_>) -> Result<()> {
        if let Some(dir) = child_dir(dir, name)? {
            self.add_files(&dir, origin)?;
        }
        Ok(())
    }

    fn add_apks(&mut self, topdir: &OwnedFd) -> Result<()> {
        let Some(dir) = child_dir(topdir, c"APKS")? else {
            return Ok(());
        };
        // The single flat APKS directory supplies every package basename.
        // Files in nested directories, the topdir, or OTHER cannot shadow it.
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_bytes().ends_with(b".apk")
                && let Some(meta) = metadata(&dir, name)?
            {
                self.add(&dir, name, &meta, Origin::Packages)?;
            }
        }
        Ok(())
    }

    fn add_subdirs(&mut self, dir: &OwnedFd) -> Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let Some(meta) = metadata(dir, name)? else {
                continue;
            };
            if FileType::from_raw_mode(meta.st_mode).is_dir() {
                self.add_named_dir(dir, name, Origin::Packages)?;
            } else {
                ensure!(
                    meta.st_nlink == 1 && FileType::from_raw_mode(meta.st_mode).is_file(),
                    "unsafe result architecture directory {name:?}"
                );
            }
        }
        Ok(())
    }

    fn copy_source_link(&self, name: &CStr, meta: &Stat, mut source: File) -> Result<()> {
        let dest = openat(
            &self.dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let copied = io::copy(&mut source, &mut File::from(dest))?;
        ensure!(
            copied == u64::try_from(meta.st_size)?,
            "Debian source size changed for {name:?}"
        );
        Ok(())
    }

    fn check_source_copy(&self, name: &CStr, meta: &Stat, mut source: File) -> Result<()> {
        let staged = openat2(&self.dir, name, FILE_FLAGS, Mode::empty(), CONFINED)?;
        let staged_meta = fstat(&staged)?;
        ensure!(
            staged_meta.st_nlink == 1 && FileType::from_raw_mode(staged_meta.st_mode).is_file(),
            "unsafe staged result {name:?}"
        );
        ensure!(
            staged_meta.st_size == meta.st_size,
            "duplicate Debian source size differs for {name:?}"
        );

        let mut staged = File::from(staged);
        let mut remaining = u64::try_from(meta.st_size)?;
        let mut original = [0; 8192];
        let mut duplicate = [0; 8192];
        while remaining != 0 {
            let size = remaining.min(original.len() as u64) as usize;
            source.read_exact(&mut original[..size])?;
            staged.read_exact(&mut duplicate[..size])?;
            ensure!(
                original[..size] == duplicate[..size],
                "duplicate Debian source contents differ for {name:?}"
            );
            remaining -= size as u64;
        }
        Ok(())
    }
}

fn open_source_link(topdir: &OwnedFd, from: &OwnedFd, name: &CStr, meta: &Stat) -> Result<File> {
    // The build has finished and its mounts have been released. obs-build
    // links original .dsc inputs and their sources into native DEBS.
    ensure!(
        meta.st_nlink == 2 && FileType::from_raw_mode(meta.st_mode).is_file(),
        "unsafe Debian source link {name:?}"
    );
    for dir in [c"SOURCES", c"SOURCES.DEB"] {
        let Some(dir) = child_dir(topdir, dir)? else {
            continue;
        };
        let fd = match openat2(
            &dir,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            CONFINED,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => continue,
            Err(Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => {
                bail!("unsafe Debian source companion {name:?}")
            }
            Err(error) => return Err(error).context("opening Debian source companion"),
        };
        if same_source(meta, &fstat(&fd)?) {
            let source = openat2(from, name, FILE_FLAGS, Mode::empty(), CONFINED)?;
            let actual = fstat(&source)?;
            ensure!(
                same_source(meta, &actual) && meta.st_size == actual.st_size,
                "Debian source link changed for {name:?}"
            );
            return Ok(File::from(source));
        }
    }
    bail!("no confined Debian source companion for {name:?}")
}

fn check_apk_magic(dir: &OwnedFd, name: &CStr) -> Result<()> {
    // APK v2 starts with a gzip member (DEFLATE). APK v3 uses ADB magic
    // instead. Check the format marker only; don't parse or rewrite members.
    const APK_V2_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];
    let mut prefix = [0; APK_V2_MAGIC.len()];
    let fd = openat2(dir, name, FILE_FLAGS, Mode::empty(), CONFINED)?;
    match File::from(fd).read_exact(&mut prefix) {
        Ok(()) if prefix == APK_V2_MAGIC => Ok(()),
        Ok(()) => bail!("invalid APK v2 magic for {name:?}"),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            bail!("truncated APK v2 magic for {name:?}")
        }
        Err(error) => Err(error).with_context(|| format!("reading APK header for {name:?}")),
    }
}

fn same_source(expected: &Stat, actual: &Stat) -> bool {
    actual.st_nlink == 2
        && actual.st_dev == expected.st_dev
        && actual.st_ino == expected.st_ino
        && FileType::from_raw_mode(actual.st_mode).is_file()
}

fn upstream_signature(name: &str) -> bool {
    name.strip_suffix(".asc").is_some_and(upstream_tarball)
}

fn upstream_tarball(name: &str) -> bool {
    [".tar.gz", ".tar.bz2", ".tar.lzma", ".tar.xz"]
        .iter()
        .filter_map(|&suffix| name.strip_suffix(suffix))
        .filter_map(|stem| stem.rsplit_once(".orig"))
        .any(|(package, component)| {
            !package.is_empty()
                && (component.is_empty() || component.len() > 1 && component.starts_with('-'))
        })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use obsr_model::xml::BuildInfo;

    use super::*;
    use crate::executor::BuildClock;

    const ARCHIVE: &str = "demo_1.orig.tar.gz";
    const DSC: &[u8] = b"Files:\n 900150983cd24fb0d6963f7d28e17f72 3 demo_1.orig.tar.gz\n";
    const APK: &[u8] = b"\x1f\x8b\x08\x00apk v2 fixture";
    const APK_SUBPACKAGE: &[u8] = b"\x1f\x8b\x08\x00apk v2 subpackage fixture";

    fn write_result(topdir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
        let path = topdir.join(name);
        fs::create_dir_all(path.parent().context("fixture directory")?)?;
        fs::write(path, bytes)?;
        Ok(())
    }

    async fn collect_success(root: &Path, layout: Layout) -> Result<BuildResult> {
        collect(
            root,
            VmType::Podman,
            layout,
            test_metadata(&BuildInfo::default()),
            Some(0),
            false,
            Samples::new(VmType::Podman),
        )
        .await
    }

    fn test_metadata(info: &BuildInfo) -> Metadata<'_> {
        Metadata {
            info,
            config: "",
            dependencies: &[],
            hostarch: "x86_64",
            workerid: "test-worker",
            jobid: 7,
            recipe: "test.spec",
            clock: BuildClock::start(),
        }
    }

    async fn pesign_result(root: &Path, code: i32, rpms: &BTreeSet<String>) -> Result<BuildResult> {
        let mut info = BuildInfo::default();
        info.reason = Some("rebuild counter sync".into());
        collect_pesign(
            root,
            VmType::Podman,
            test_metadata(&info),
            Some(code),
            false,
            Samples::new(VmType::Podman),
            rpms.clone(),
        )
        .await
    }

    #[tokio::test]
    async fn pesign_publishes_attempt_outputs_from_leap_rpm_topdir() -> Result<()> {
        let slot = tempfile::tempdir()?;
        let mount = vm::build_root(slot.path());
        let topdir = mount.join("usr/src/packages");
        for input in [
            "SOURCES/repackage.spec",
            "SOURCES/demo.cpio.rsasign",
            "SOURCES/demo.cpio.rsasign.sig",
            "SOURCES/demo-1-1.x86_64.rpm",
            "SOURCES/previous-report",
            "BUILD/repackage.spec",
        ] {
            write_result(&topdir, input, b"not an output")?;
        }
        symlink("usr/src/packages", mount.join(RESULT_DIR))?;
        let mut expected = BTreeSet::new();
        for (dir, name) in [
            ("RPMS/x86_64/", "demo-1-1.x86_64.rpm"),
            ("RPMS/noarch/", "demo-doc-1-1.noarch.rpm"),
            ("SRPMS/", "demo-1-1.src.rpm"),
            ("SRPMS/", "demo-extra-1-1.nosrc.rpm"),
            ("OTHER/", "demo-debuginfo-1-1.x86_64.rpm"),
            ("OTHER/", "demo-debugsource-1-1.x86_64.rpm"),
            ("OTHER/", "demo-32bit-1-1.x86_64.rpm"),
            ("", "demo-flat-1-1.noarch.rpm"),
        ] {
            write_result(&topdir, &format!("{dir}{name}"), name.as_bytes())?;
            expected.insert(name.to_owned());
        }
        write_result(&topdir, "OTHER/rpmlint.log", b"current lint report")?;
        write_result(&topdir, "OTHER/_statistics", b"TIME_main_build: 17\n")?;

        let result = pesign_result(slot.path(), 0, &expected).await?;
        assert_eq!(result.outcome, JobOutcome::Succeeded);
        for name in &expected {
            assert_eq!(fs::read(&result.files[name])?, name.as_bytes());
        }
        assert_eq!(
            result.files.len(),
            expected.len() + 3,
            "only current RPMs, the lint report and worker metadata should be published"
        );
        assert_eq!(
            fs::read(&result.files["rpmlint.log"])?,
            b"current lint report"
        );
        assert!(fs::read_to_string(&result.files["_statistics"])?.contains("<buildstatistics>"));
        assert!(result.files.contains_key("_buildenv"));
        Ok(())
    }

    #[tokio::test]
    async fn pesign_rejects_invalid_artifacts_before_normal_filters() -> Result<()> {
        for (path, diagnostic) in [
            ("followup.spec", "spec or signing sidecar"),
            (
                "OTHER/intermediate/nested/repackage.spec",
                "spec or signing sidecar",
            ),
            ("RPMS/demo.cpio.rsasign", "spec or signing sidecar"),
            (
                "SRPMS/logs/demo.cpio.rsasign.sig",
                "spec or signing sidecar",
            ),
            ("OTHER/demo.cpio.rsasign.sig", "spec or signing sidecar"),
            ("OTHER/demo.ddeb", "non-RPM package"),
            ("DEBS/amd64/demo.deb", "non-RPM package"),
            ("ARCHPKGS/demo.pkg.tar.bz2", "non-RPM package"),
            ("APKS/demo.apk", "non-RPM package"),
            ("RPMS/demo-1-1.x86_64.rpm", "duplicate pesign RPM"),
            ("OTHER/nested/demo-1-1.x86_64.rpm", "duplicate pesign RPM"),
            (
                "SRPMS/pesign-repackage-1.0-1.src.rpm",
                "unexpected pesign RPM",
            ),
        ] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            let rpm = "demo-1-1.x86_64.rpm";
            write_result(&topdir, &format!("RPMS/x86_64/{rpm}"), b"package")?;
            write_result(&topdir, path, b"invalid artifact")?;

            let result = pesign_result(slot.path(), 0, &BTreeSet::from([rpm.to_owned()])).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{path}");
            assert!(result.files.is_empty(), "{path}");
            assert!(!slot.path().join(STAGED_RESULTS).exists(), "{path}");
            let log = fs::read_to_string(slot.path().join(".build.log"))?;
            assert!(log.contains(diagnostic), "{path}: {log}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn pesign_rejects_missing_and_unpublishable_rpms() -> Result<()> {
        let normal = "demo-1-1.x86_64.rpm";
        for (extra_path, expected, diagnostic) in [
            (None, "demo-1-1.src.rpm", "missing pesign RPM"),
            (None, "demo-doc-1-1.noarch.rpm", "missing pesign RPM"),
            (None, "demo-debuginfo-1-1.x86_64.rpm", "missing pesign RPM"),
            (
                Some("OTHER/logs/demo-1-1.src.rpm"),
                "demo-1-1.src.rpm",
                "do not match the published result layout",
            ),
        ] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            write_result(&topdir, &format!("RPMS/x86_64/{normal}"), b"package")?;
            if let Some(path) = extra_path {
                write_result(&topdir, path, b"hidden package")?;
            }
            let rpms = BTreeSet::from([normal.to_owned(), expected.to_owned()]);
            let result = pesign_result(slot.path(), 0, &rpms).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{expected}");
            assert!(result.files.is_empty(), "{expected}");
            let log = fs::read_to_string(slot.path().join(".build.log"))?;
            assert!(log.contains(diagnostic), "{expected}: {log}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn pesign_cannot_publish_unchanged_or_generated_buildreqs() -> Result<()> {
        for (code, artifact, diagnostic) in [
            (2, None, "not report unchanged"),
            (0, Some("same_result_marker"), "not report unchanged"),
            (
                0,
                Some("OTHER/_generated_buildreqs"),
                "generated build requirements",
            ),
            (
                9,
                Some("OTHER/_generated_buildreqs"),
                "generated build requirements",
            ),
        ] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            let rpm = "demo-1-1.x86_64.rpm";
            write_result(&topdir, &format!("RPMS/x86_64/{rpm}"), b"package")?;
            if let Some(path) = artifact {
                write_result(&topdir, path, b"dependency\n")?;
            }

            let result =
                pesign_result(slot.path(), code, &BTreeSet::from([rpm.to_owned()])).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{code}: {artifact:?}");
            assert!(result.files.is_empty(), "{code}: {artifact:?}");
            let log = fs::read_to_string(slot.path().join(".build.log"))?;
            assert!(log.contains(diagnostic), "{code}: {log}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn unchanged_without_guest_results_has_worker_statistics() -> Result<()> {
        let slot = tempfile::tempdir()?;
        fs::create_dir(vm::build_root(slot.path()))?;
        let result = collect(
            slot.path(),
            VmType::Podman,
            Layout::Rpm,
            test_metadata(&BuildInfo::default()),
            Some(2),
            false,
            Samples::new(VmType::Podman),
        )
        .await?;
        assert_eq!(result.outcome, JobOutcome::Unchanged);
        assert_eq!(
            result.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["_statistics"]
        );
        assert!(fs::read_to_string(&result.files["_statistics"])?.contains("<buildstatistics>"));
        Ok(())
    }

    #[tokio::test]
    async fn reserves_metadata_names_without_accepting_guest_files() -> Result<()> {
        for unsafe_link in [false, true] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            write_result(&topdir, "RPMS/x86_64/test.rpm", b"package")?;
            write_result(&topdir, "_buildenv", b"not the real build environment")?;
            write_result(&topdir, "OTHER/_buildenv", b"another guest collision")?;
            let stats = "OTHER/_statistics";
            if unsafe_link {
                symlink(slot.path().join("untrusted-target"), topdir.join(stats))?;
            } else {
                write_result(
                    &topdir,
                    stats,
                    b"TIME_main_build: 321\nTIME_cpusteal: 1\nTIME_total: 999\n\
                      MAX_mb_used_memory: 41\nMAX_mb_used_on_disk: 42\nIO_sectors_read: 9\n",
                )?;
            }
            let result = collect_success(slot.path(), Layout::Rpm).await?;
            if unsafe_link {
                assert_eq!(result.outcome, JobOutcome::Failed);
                assert!(result.files.is_empty());
            } else {
                assert_eq!(result.outcome, JobOutcome::Succeeded);
                assert!(fs::read_to_string(&result.files["_buildenv"])?.contains("<buildinfo"));
                let published = fs::read_to_string(&result.files["_statistics"])?;
                assert!(published.contains("<main>\n      <time unit=\"s\">321</time>"));
                for rejected in ["<memory>", "<disk>", "<cpusteal>", ">999<"] {
                    assert!(!published.contains(rejected), "reported {rejected}");
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn disk_vm_reads_only_bounded_other_statistics() -> Result<()> {
        for oversized in [false, true] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            write_result(&topdir, "RPMS/x86_64/test.rpm", b"package")?;
            write_result(&topdir, "_statistics", b"TIME_postchecks: 123\n")?;
            write_result(&topdir, "OTHER/_statistics", b"TIME_main_build: 17\n")?;
            if oversized {
                fs::OpenOptions::new()
                    .write(true)
                    .open(topdir.join("OTHER/_statistics"))?
                    .set_len(STATISTICS_MAX_BYTES + 1)?;
            }
            let result = collect(
                slot.path(),
                VmType::Kvm,
                Layout::Rpm,
                test_metadata(&BuildInfo::default()),
                Some(0),
                false,
                Samples::new(VmType::Kvm),
            )
            .await?;
            assert_eq!(result.outcome, JobOutcome::Succeeded);
            let stats = fs::read_to_string(&result.files["_statistics"])?;
            assert_eq!(stats.contains("<main>"), !oversized);
            assert!(!stats.contains("<postchecks>"));
        }
        Ok(())
    }

    #[test]
    fn maps_obs_build_exit_statuses() {
        for (code, package_error, outcome, drain) in [
            (Some(0), false, JobOutcome::Succeeded, false),
            (Some(2), false, JobOutcome::Unchanged, false),
            (Some(3), false, JobOutcome::Badhost, false),
            (Some(3), true, JobOutcome::Failed, false),
            (Some(4), false, JobOutcome::Badhost, true),
            (Some(4), true, JobOutcome::Failed, true),
            (Some(9), false, JobOutcome::Failed, false),
            (None, false, JobOutcome::Failed, false),
        ] {
            let result = exit_result(code, package_error);
            assert_eq!(
                (result.outcome, result.drain.is_some()),
                (outcome, drain),
                "{code:?}"
            );
        }
    }

    #[tokio::test]
    async fn collects_only_the_recipe_result_directories() -> Result<()> {
        for (recipe, engine, kept, ignored) in [
            (
                "test.spec",
                None,
                &["RPMS/x86_64/test.rpm"][..],
                "DEBS/test.deb",
            ),
            (
                "_service:src:debian.control",
                Some(b"debootstrap".as_slice()),
                &["DEBS/test.deb", "DEBS/test.ddeb"][..],
                "DEBS/amd64/ignored.deb",
            ),
            (
                "test.spec",
                Some(b"debbuild".as_slice()),
                &["DEBS/amd64/test.deb", "SDEBS/test.tar.gz"][..],
                "DEBS/ignored.deb",
            ),
            (
                "_service:src:PKGBUILD",
                None,
                &[
                    "ARCHPKGS/foo.pkg.tar.gz",
                    "ARCHPKGS/bar.pkg.tar.xz",
                    "ARCHPKGS/baz.pkg.tar.zst",
                ][..],
                "APKS/test.apk",
            ),
        ] {
            let root = tempfile::tempdir()?;
            let mount = vm::build_root(root.path());
            let packages = mount.join(RESULT_DIR);
            for artifact in kept.iter().copied().chain([ignored, "OTHER/common.txt"]) {
                write_result(&packages, artifact, b"artifact")?;
            }
            if engine == Some(b"debbuild") {
                fs::create_dir(packages.join("SOURCES"))?;
                symlink("SOURCES", packages.join("SPECS"))?;
            }
            let kind = RecipeType::from_recipe_name(recipe.as_bytes()).context("recipe fixture")?;
            let result = collect_success(root.path(), Layout::for_recipe(kind, engine)).await?;
            assert_eq!(result.outcome, JobOutcome::Succeeded, "{recipe}");
            assert!(result.files.contains_key("common.txt"));
            for kept in kept {
                let basename = kept.rsplit('/').next().context("expected basename")?;
                assert_eq!(fs::read(&result.files[basename])?, b"artifact", "{kept}");
            }
            let ignored = ignored
                .rsplit('/')
                .next()
                .context("ignored artifact basename")?;
            assert!(!result.files.contains_key(ignored));
        }
        Ok(())
    }

    #[tokio::test]
    async fn apk_upload_keeps_flat_packages_and_controlled_metadata_only() -> Result<()> {
        let slot = tempfile::tempdir()?;
        let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
        for (path, bytes) in [
            ("APKS/demo.apk", APK),
            ("APKS/demo-doc.apk", APK_SUBPACKAGE),
            ("APKS/nested/demo.apk", b"not the flat package"),
            ("demo.apk", b"not the flat package"),
            ("OTHER/demo.apk", b"not the flat package"),
            ("APKS/APKINDEX.tar.gz", b"repository index"),
            ("OTHER/APKINDEX.tar.gz", b"repository index"),
            ("demo.rsa", b"private key"),
            ("APKS/demo.rsa.pub", b"public key"),
            ("OTHER/demo.rsa.pub", b"public key"),
            ("ARCHPKGS/foreign.pkg.tar.zst", b"not an APK"),
            ("_buildenv", b"not the worker build environment"),
            ("OTHER/_statistics", b"not the worker statistics"),
            ("logfile", b"not the worker log"),
            ("OTHER/meta", b"not worker metadata"),
            ("same_result_marker", b"not an APK result marker"),
        ] {
            write_result(&topdir, path, bytes)?;
        }
        let kind = RecipeType::from_recipe_name(b"_service:src:APKBUILD").context("APKBUILD")?;
        let result = collect_success(slot.path(), Layout::for_recipe(kind, None)).await?;
        assert_eq!(result.outcome, JobOutcome::Succeeded);
        assert_eq!(
            result.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["_buildenv", "_statistics", "demo-doc.apk", "demo.apk"]
        );
        assert_eq!(fs::read(&result.files["demo.apk"])?, APK);
        assert_eq!(fs::read(&result.files["demo-doc.apk"])?, APK_SUBPACKAGE);
        assert!(fs::read_to_string(&result.files["_buildenv"])?.contains("<buildinfo"));
        assert!(fs::read_to_string(&result.files["_statistics"])?.contains("<buildstatistics>"));
        Ok(())
    }

    #[tokio::test]
    async fn apk_upload_rejects_invalid_packages_even_with_a_valid_primary() -> Result<()> {
        for bytes in [
            b"".as_slice(),
            b"\x1f\x8b",
            b"\x1f\x8b\x07",
            b"not an APK",
            b"ADB.",
            b"ADBd",
            b"ADBc",
        ] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            write_result(&topdir, "APKS/demo.apk", APK)?;
            write_result(&topdir, "APKS/invalid.apk", bytes)?;
            let result = collect_success(slot.path(), Layout::Apk).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{bytes:?}");
            assert!(result.files.is_empty(), "{bytes:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn apk_upload_rejects_linked_package_paths_and_non_regular_apks() -> Result<()> {
        for case in [
            "APKS symlink",
            "APK symlink",
            "APK hardlink",
            "APK directory",
        ] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            if case == "APKS symlink" {
                write_result(&topdir, "packages/demo.apk", APK)?;
                symlink("packages", topdir.join("APKS"))?;
            } else {
                write_result(&topdir, "APKS/demo.apk", APK)?;
                let invalid = topdir.join("APKS/invalid.apk");
                match case {
                    "APK symlink" => symlink("demo.apk", invalid)?,
                    "APK hardlink" => fs::hard_link(topdir.join("APKS/demo.apk"), invalid)?,
                    "APK directory" => fs::create_dir(invalid)?,
                    _ => unreachable!(),
                }
            }
            let result = collect_success(slot.path(), Layout::Apk).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{case}");
            assert!(result.files.is_empty(), "{case}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn confines_result_topdir_and_rejects_unexpected_links() -> Result<()> {
        for vm in [VmType::Kvm, VmType::Podman] {
            for attack in [
                "none",
                "topdir",
                "nested",
                "directory",
                "symlink",
                "hardlink",
            ] {
                let root = tempfile::tempdir()?;
                let secret = root.path().join("secret");
                fs::write(&secret, b"outside")?;
                let mount = vm::build_root(root.path());
                let topdir = mount.join("usr/src/packages");
                write_result(&topdir, "RPMS/x86_64/good.rpm", b"inside")?;
                fs::create_dir_all(topdir.join("OTHER"))?;
                let packages = mount.join(RESULT_DIR);
                match attack {
                    "topdir" => symlink(root.path(), &packages)?,
                    "nested" => {
                        symlink("usr/src/packages", mount.join("alias"))?;
                        symlink("alias", &packages)?;
                    }
                    _ => symlink("usr/src/packages", &packages)?,
                }
                match attack {
                    "directory" => symlink(root.path(), topdir.join("SRPMS"))?,
                    "symlink" => symlink(&secret, topdir.join("bad"))?,
                    "hardlink" => fs::hard_link(&secret, topdir.join("OTHER/hard"))?,
                    _ => {}
                }
                let result = collect(
                    root.path(),
                    vm,
                    Layout::Rpm,
                    test_metadata(&BuildInfo::default()),
                    Some(0),
                    false,
                    Samples::new(vm),
                )
                .await?;
                if attack == "none" {
                    assert_eq!(result.outcome, JobOutcome::Succeeded, "{vm:?}");
                    assert_eq!(fs::read(&result.files["good.rpm"])?, b"inside", "{vm:?}");
                } else {
                    assert_eq!(result.outcome, JobOutcome::Failed, "{vm:?} {attack}");
                    assert!(result.files.is_empty(), "{vm:?} {attack}");
                }
                assert_eq!(fs::read(secret)?, b"outside", "{vm:?} {attack}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_success_without_a_nonempty_primary_in_the_selected_layout() -> Result<()> {
        for (layout, path, bytes) in [
            (Layout::NativeDeb, "test.deb", b"not a primary".as_slice()),
            (Layout::NativeDeb, "OTHER/test.deb", b"not a primary"),
            (Layout::NativeDeb, "DEBS/test.ddeb", b"debug only"),
            (Layout::NativeDeb, "DEBS/test.deb", b""),
            (Layout::Debbuild, "SDEBS/test.deb", b"wrong directory"),
            (Layout::Debbuild, "DEBS/test.deb", b"wrong directory"),
            (Layout::Arch, "ARCHPKGS/test.deb", b"wrong format"),
            (Layout::Arch, "ARCHPKGS/test.pkg.tar.zst", b""),
            (Layout::Arch, "OTHER/_statistics", b"not a package"),
            (Layout::Apk, "test.apk", APK),
            (Layout::Apk, "OTHER/test.apk", APK),
            (Layout::Apk, "APKS/nested/test.apk", APK),
            (Layout::Apk, "APKS/APKINDEX.tar.gz", b"repository index"),
        ] {
            let root = tempfile::tempdir()?;
            let mount = vm::build_root(root.path());
            write_result(&mount.join(RESULT_DIR), path, bytes)?;
            let result = collect_success(root.path(), layout).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{layout:?} {path}");
            assert!(result.files.is_empty(), "{layout:?} {path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn copies_native_debian_source_hardlinks_into_private_single_link_results() -> Result<()>
    {
        for source_dir in ["SOURCES", "SOURCES.DEB"] {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            write_result(&topdir, "DEBS/demo_1_amd64.deb", b"abc")?;
            write_result(&topdir, "DEBS/demo_1_amd64.buildinfo", b"buildinfo")?;
            write_result(
                &topdir,
                "DEBS/demo_1_amd64.changes",
                b"Files:\n 900150983cd24fb0d6963f7d28e17f72 3 misc optional demo_1_amd64.deb\n",
            )?;
            for (name, bytes) in [("demo_1.dsc", DSC), (ARCHIVE, b"abc")] {
                let source = format!("{source_dir}/{name}");
                write_result(&topdir, &source, bytes)?;
                fs::hard_link(topdir.join(source), topdir.join("DEBS").join(name))?;
            }

            let result = collect_success(slot.path(), Layout::NativeDeb).await?;
            assert_eq!(result.outcome, JobOutcome::Succeeded, "{source_dir}");
            for (name, bytes) in [("demo_1.dsc", DSC), (ARCHIVE, b"abc")] {
                let staged = &result.files[name];
                let staged_meta = fs::metadata(staged)?;
                let source_meta = fs::metadata(topdir.join(source_dir).join(name))?;
                assert_eq!(fs::read(staged)?, bytes, "{name}");
                assert_eq!(staged_meta.nlink(), 1, "{name}");
                assert_ne!(staged_meta.ino(), source_meta.ino(), "{name}");
                assert_eq!(source_meta.nlink(), 2, "{name}");
            }
            assert_eq!(
                fs::read(&result.files["demo_1_amd64.buildinfo"])?,
                b"buildinfo"
            );
            assert!(result.files.contains_key("demo_1_amd64.changes"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_debian_links_without_a_unique_declared_source() -> Result<()> {
        for case in ["different_inode", "third_link", "undeclared", "debbuild"] {
            let slot = tempfile::tempdir()?;
            let layout = if case == "debbuild" {
                Layout::Debbuild
            } else {
                Layout::NativeDeb
            };
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            let outputs = topdir.join(if case == "debbuild" {
                "DEBS/amd64"
            } else {
                "DEBS"
            });
            write_result(&outputs, "demo_1_amd64.deb", b"abc")?;
            let src_dir = topdir.join("SOURCES");
            write_result(&src_dir, ARCHIVE, b"abc")?;
            if case != "undeclared" {
                write_result(&outputs, "demo_1.dsc", DSC)?;
            }
            let other = slot.path().join(ARCHIVE);
            if case == "different_inode" {
                fs::write(&other, b"abc")?;
                fs::hard_link(&other, outputs.join(ARCHIVE))?;
            } else {
                fs::hard_link(src_dir.join(ARCHIVE), outputs.join(ARCHIVE))?;
                if case == "third_link" {
                    fs::hard_link(src_dir.join(ARCHIVE), &other)?;
                }
            }
            let result = collect_success(slot.path(), layout).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{case}");
            assert!(result.files.is_empty(), "{case}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn merges_only_identical_declared_native_debian_upstream_copies() -> Result<()> {
        const MAIN: &str = "demo_1_amd64.deb";
        const DEBUG: &str = "demo-dbgsym_1_amd64.deb";
        const CHANGES: &[u8] = b"Files:\n\
             \x20900150983cd24fb0d6963f7d28e17f72 3 misc optional demo_1_amd64.deb\n\
             \x20900150983cd24fb0d6963f7d28e17f72 3 debug optional demo-dbgsym_1_amd64.deb\n";
        let cases = [
            "valid",
            "different_content",
            "different_size",
            "wrong_digest",
            "wrong_declared_size",
            "undeclared",
            "third_result",
            "wrong_origin",
            "unlinked_duplicate",
            "wrong_companion",
            "extra_link",
            "symlink",
            "duplicate_binary",
            "duplicate_control",
            "debbuild",
        ];
        for case in cases {
            let slot = tempfile::tempdir()?;
            let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
            let debbuild = case == "debbuild";
            let debs = topdir.join(if debbuild { "DEBS/amd64" } else { "DEBS" });
            let source = topdir.join("SOURCES");
            write_result(&topdir, ARCHIVE, b"abc")?;
            write_result(&source, ARCHIVE, b"abc")?;
            for package in [MAIN, DEBUG] {
                write_result(&debs, package, b"abc")?;
            }
            write_result(&debs, "demo_1_amd64.changes", CHANGES)?;
            match case {
                "undeclared" => {}
                "wrong_digest" => write_result(
                    &debs,
                    "demo_1.dsc",
                    b"Files:\n 00000000000000000000000000000000 3 demo_1.orig.tar.gz\n",
                )?,
                "wrong_declared_size" => write_result(
                    &debs,
                    "demo_1.dsc",
                    b"Files:\n 900150983cd24fb0d6963f7d28e17f72 4 demo_1.orig.tar.gz\n",
                )?,
                _ => {
                    write_result(&source, "demo_1.dsc", DSC)?;
                    fs::hard_link(source.join("demo_1.dsc"), debs.join("demo_1.dsc"))?;
                }
            }
            let companion = source.join(ARCHIVE);
            let duplicate = debs.join(ARCHIVE);
            match case {
                "wrong_origin" => write_result(&topdir.join("OTHER"), ARCHIVE, b"abc")?,
                "unlinked_duplicate" => write_result(&debs, ARCHIVE, b"abc")?,
                "symlink" => symlink(&companion, &duplicate)?,
                "wrong_companion" => {
                    fs::write(slot.path().join(ARCHIVE), b"abc")?;
                    fs::hard_link(slot.path().join(ARCHIVE), &duplicate)?;
                }
                _ => fs::hard_link(&companion, &duplicate)?,
            }
            match case {
                "different_content" => fs::write(topdir.join(ARCHIVE), b"abd")?,
                "different_size" => fs::write(topdir.join(ARCHIVE), b"abcd")?,
                "third_result" => write_result(&topdir.join("OTHER"), ARCHIVE, b"abc")?,
                "extra_link" => fs::hard_link(companion, slot.path().join(ARCHIVE))?,
                "duplicate_binary" => write_result(&topdir, MAIN, b"abc")?,
                "duplicate_control" => write_result(&topdir, "demo_1_amd64.changes", CHANGES)?,
                _ => {}
            }

            let layout = if debbuild {
                Layout::Debbuild
            } else {
                Layout::NativeDeb
            };
            let result = collect_success(slot.path(), layout).await?;
            if case == "valid" {
                assert_eq!(result.outcome, JobOutcome::Succeeded);
                assert_eq!(
                    result.files.keys().map(String::as_str).collect::<Vec<_>>(),
                    [
                        "_buildenv",
                        "_statistics",
                        DEBUG,
                        "demo_1.dsc",
                        ARCHIVE,
                        "demo_1_amd64.changes",
                        MAIN,
                    ]
                );
                for name in [ARCHIVE, MAIN, DEBUG] {
                    assert_eq!(fs::read(&result.files[name])?, b"abc", "{name}");
                }
                assert_eq!(fs::metadata(&result.files[ARCHIVE])?.nlink(), 1);
            } else {
                assert_eq!(result.outcome, JobOutcome::Failed, "{case}");
                assert!(result.files.is_empty(), "{case}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_project_signature_sidecars_and_missing_changes_references() -> Result<()> {
        for (name, bytes) in [
            ("DEBS/demo.deb.asc", b"not a project signature".as_slice()),
            ("OTHER/demo.deb.sig", b"not a project signature"),
            (
                "DEBS/demo.changes",
                b"Files:\n 900150983cd24fb0d6963f7d28e17f72 3 misc optional missing.deb\n",
            ),
        ] {
            let root = tempfile::tempdir()?;
            let topdir = vm::build_root(root.path()).join(RESULT_DIR);
            write_result(&topdir, "DEBS/demo.deb", b"abc")?;
            write_result(&topdir, name, bytes)?;
            let result = collect_success(root.path(), Layout::NativeDeb).await?;
            assert_eq!(result.outcome, JobOutcome::Failed, "{name}");
            assert!(result.files.is_empty(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn duplicate_flattened_basename_is_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mount = vm::build_root(root.path());
        let packages = mount.join(RESULT_DIR);
        for arch in ["x86_64", "noarch"] {
            let dir = packages.join("RPMS").join(arch);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("same.rpm"), arch)?;
        }
        let result = exit_result(Some(0), false);
        let error = collect_files(
            &mount,
            Layout::Rpm,
            None,
            false,
            VmType::Podman,
            result,
            None,
        )
        .expect_err("duplicate result basenames must not overwrite each other");
        assert!(
            error
                .to_string()
                .contains("duplicate build result basename same.rpm")
        );
        Ok(())
    }

    #[test]
    fn checks_generated_requires_and_converts_changed_build() -> Result<()> {
        for (contents, expected, outcome) in [
            (
                b"abc".as_slice(),
                Some(0x900150983cd24fb0d6963f7d28e17f72),
                Some(JobOutcome::Succeeded),
            ),
            (b"abc".as_slice(), None, Some(JobOutcome::Genbuildreqs)),
            (b"abc\n".as_slice(), None, Some(JobOutcome::Genbuildreqs)),
            (b"abc\t".as_slice(), None, None),
            (b"abc\xff".as_slice(), None, None),
        ] {
            let root = tempfile::tempdir()?;
            let mount = vm::build_root(root.path());
            let packages = mount.join(RESULT_DIR);
            fs::create_dir_all(packages.join("OTHER"))?;
            write_result(&packages, "RPMS/x86_64/test.rpm", b"package")?;
            fs::write(packages.join("OTHER/_generated_buildreqs"), contents)?;
            let actual = collect_files(
                &mount,
                Layout::Rpm,
                expected,
                false,
                VmType::Podman,
                exit_result(Some(0), false),
                None,
            );
            assert_eq!(
                actual
                    .as_ref()
                    .ok()
                    .map(|collected| collected.result.outcome),
                outcome,
                "{contents:?}"
            );
            if outcome == Some(JobOutcome::Genbuildreqs) {
                let result = actual?.result;
                assert_eq!(fs::read(&result.files["_generated_buildreqs"])?, contents);
                assert!(!result.files.contains_key("test.rpm"));
            }
        }

        let root = tempfile::tempdir()?;
        let path = root.path().join("_generated_buildreqs");
        let file = File::create(path)?;
        let dir = open(root.path(), DIR_FLAGS, Mode::empty())?;
        file.set_len(GENERATED_MAX_BYTES + 1)?;
        assert!(generated_requirements(&dir, None).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn apk_upload_preserves_the_generated_requirements_outcome() -> Result<()> {
        let slot = tempfile::tempdir()?;
        let topdir = vm::build_root(slot.path()).join(RESULT_DIR);
        write_result(&topdir, "APKS/demo.apk", APK)?;
        write_result(&topdir, "OTHER/_generated_buildreqs", b"demo-dev\n")?;
        write_result(&topdir, "OTHER/APKINDEX.tar.gz", b"repository index")?;
        let result = collect_success(slot.path(), Layout::Apk).await?;
        assert_eq!(result.outcome, JobOutcome::Genbuildreqs);
        assert_eq!(
            result.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["_generated_buildreqs"]
        );
        assert_eq!(
            fs::read(&result.files["_generated_buildreqs"])?,
            b"demo-dev\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn marker_never_hides_failure_or_prevents_counter_sync() -> Result<()> {
        for (code, reason, expected) in [
            (Some(1), None, JobOutcome::Failed),
            (None, None, JobOutcome::Failed),
            (Some(0), None, JobOutcome::Unchanged),
            (Some(0), Some("rebuild counter sync"), JobOutcome::Succeeded),
            (Some(2), Some("rebuild counter sync"), JobOutcome::Succeeded),
        ] {
            let mut info = BuildInfo::default();
            info.reason = reason.map(str::to_owned);
            let root = tempfile::tempdir()?;
            let mount = vm::build_root(root.path());
            let packages = mount.join(RESULT_DIR);
            fs::create_dir_all(packages.join("OTHER"))?;
            fs::write(packages.join("same_result_marker"), b"")?;
            fs::write(packages.join("OTHER/_statistics"), b"stat")?;
            write_result(&packages, "RPMS/x86_64/test.rpm", b"package")?;
            let result = collect(
                root.path(),
                VmType::Podman,
                Layout::Rpm,
                test_metadata(&info),
                code,
                false,
                Samples::new(VmType::Podman),
            )
            .await?;
            assert_eq!(result.outcome, expected, "{code:?} {reason:?}");
            assert_eq!(
                result.files.contains_key("test.rpm"),
                expected == JobOutcome::Succeeded
            );
            if expected == JobOutcome::Unchanged {
                assert_eq!(
                    result.files.keys().map(String::as_str).collect::<Vec<_>>(),
                    ["_statistics"]
                );
            }
            assert_eq!(
                result.files.contains_key("_buildenv"),
                expected == JobOutcome::Succeeded
            );
            assert_eq!(
                result.files.contains_key("_statistics"),
                matches!(expected, JobOutcome::Succeeded | JobOutcome::Unchanged)
            );
        }
        Ok(())
    }
}
