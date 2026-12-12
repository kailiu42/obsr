use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use obsr_model::xml::BuildInfo;
use obsr_proto::dataplane::validate_result_name;
use obsr_proto::worker::v1::JobOutcome;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, open, openat, openat2, renameat,
    statat,
};
use rustix::io::Errno;

use super::{BuildResult, VmType};
use super::{process, vm};

const RESULT_DIR: &str = ".build.packages";
const GENERATED: &CStr = c"_generated_buildreqs";
const MARKER: &CStr = c"same_result_marker";
const GENERATED_MAX_BYTES: u64 = 100_000;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);

pub(super) async fn collect(
    root: &Path,
    vm: VmType,
    recipe: &str,
    info: &BuildInfo,
    code: Option<i32>,
    package_error: bool,
) -> Result<BuildResult> {
    let counter_sync = info.reason.as_deref() == Some("rebuild counter sync");
    let mut result = exit_result(code, package_error);
    if counter_sync && result.outcome == JobOutcome::Unchanged {
        result.outcome = JobOutcome::Succeeded;
    }
    if matches!(code, Some(3 | 4)) {
        return Ok(result);
    }
    let recipe_kind = RecipeKind::for_name(recipe);
    let expected = info
        .genbuildreqs
        .as_ref()
        .and_then(|md5| u128::from_str_radix(md5.as_str(), 16).ok());
    let mount = vm::build_root(root, vm);
    let collected = tokio::task::spawn_blocking(move || {
        collect_files(&mount, recipe_kind, expected, counter_sync, &mut result)?;
        Ok::<_, anyhow::Error>(result)
    })
    .await?;
    match collected {
        Ok(result) => Ok(result),
        Err(error) => {
            process::note(root, &format!("invalid build results: {error:#}")).await?;
            // Invalid layout and output are job errors. A failed disk operation
            // rather than an invalid file is a host error.
            let host = error.downcast_ref::<std::io::Error>().is_some()
                || error.downcast_ref::<Errno>().is_some();
            Ok(BuildResult::empty(if host {
                JobOutcome::Badhost
            } else {
                JobOutcome::Failed
            }))
        }
    }
}

fn exit_result(code: Option<i32>, package_error: bool) -> BuildResult {
    let outcome = match code {
        Some(0) => JobOutcome::Succeeded,
        Some(2) => JobOutcome::Unchanged,
        Some(3 | 4) if !package_error => JobOutcome::Badhost,
        _ => JobOutcome::Failed,
    };
    BuildResult {
        drain: code == Some(4),
        ..BuildResult::empty(outcome)
    }
}

#[derive(Clone, Copy)]
enum RecipeKind {
    Rpm,
    Deb,
    Arch,
    Apk,
}

impl RecipeKind {
    fn for_name(name: &str) -> Self {
        if name.ends_with(".dsc") {
            Self::Deb
        } else if name.ends_with("PKGBUILD") {
            Self::Arch
        } else if name.ends_with("APKBUILD") {
            Self::Apk
        } else {
            Self::Rpm
        }
    }

    fn collect(self, dir: &OwnedFd, staged: &mut Stage) -> Result<()> {
        match self {
            Self::Rpm => {
                if let Some(rpms) = child_dir(dir, c"RPMS")? {
                    staged.add_subdirs(&rpms)?;
                }
                staged.add_named_dir(dir, c"SRPMS")?;
            }
            Self::Deb => {
                // debbuild emits architecture subdirectories when it also
                // produces SDEBS; native Debian builds put files in DEBS.
                if let Some(sdebs) = child_dir(dir, c"SDEBS")? {
                    if let Some(debs) = child_dir(dir, c"DEBS")? {
                        staged.add_subdirs(&debs)?;
                    }
                    staged.add_files(&sdebs)?;
                } else {
                    staged.add_named_dir(dir, c"DEBS")?;
                }
            }
            Self::Arch => staged.add_named_dir(dir, c"ARCHPKGS")?,
            Self::Apk => staged.add_named_dir(dir, c"APKS")?,
        }
        Ok(())
    }
}

fn collect_files(
    mount: &Path,
    recipe: RecipeKind,
    expected: Option<u128>,
    counter_sync: bool,
    result: &mut BuildResult,
) -> Result<()> {
    let Some(dir) = result_dir(mount)? else {
        ensure!(
            result.outcome != JobOutcome::Succeeded,
            "obs-build produced no result directory"
        );
        return Ok(());
    };
    if result.outcome == JobOutcome::Succeeded && !counter_sync && regular(&dir, MARKER)? {
        result.outcome = JobOutcome::Unchanged;
    }

    let other = child_dir(&dir, c"OTHER")?;
    let mut staged = Stage::new(mount.parent().context("build root has no slot directory")?)?;
    if let Some(other) = &other
        && let Some(changed) = generated_requirements(other, expected)?
    {
        if changed {
            result.outcome = JobOutcome::Genbuildreqs;
        }
        if result.outcome != JobOutcome::Unchanged {
            staged.add(other, GENERATED)?;
        }
    }
    match result.outcome {
        JobOutcome::Succeeded => {
            let generated_count = staged.files.len();
            staged.add_files(&dir)?;
            recipe.collect(&dir, &mut staged)?;
            if let Some(other) = &other {
                staged.add_files(other)?;
            }
            ensure!(
                staged.files.len() > generated_count,
                "obs-build produced no artifacts"
            );
        }
        JobOutcome::Unchanged => {
            if let Some(other) = &other {
                staged.add(other, c"_statistics")?;
            }
        }
        _ => {}
    }
    result.files = staged.files;
    Ok(())
}

fn result_dir(mount: &Path) -> Result<Option<OwnedFd>> {
    let base = open(mount, DIR_FLAGS, Mode::empty()).context("opening executed build root")?;
    let path = mount.join(RESULT_DIR);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("reading obs-build results directory"),
    };
    if metadata.is_dir() {
        return child_dir(&base, c".build.packages");
    }
    ensure!(metadata.is_symlink(), "result path is not a directory");

    // Chroot and container obs-build make .build.packages a relative symlink
    // to the recipe's topdir. Accept only that one local redirection; neither
    // its target components nor anything below it may traverse another symlink.
    let target = fs::read_link(&path).context("reading obs-build topdir link")?;
    ensure!(
        !target.as_os_str().is_empty()
            && target
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "result directory link escapes the build root"
    );
    let flags = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    match openat2(&base, &target, DIR_FLAGS, Mode::empty(), flags) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => bail!("unsafe result directory link"),
        Err(error) => Err(error).context("opening obs-build topdir"),
    }
}

fn child_dir(dir: &OwnedFd, name: &CStr) -> Result<Option<OwnedFd>> {
    match openat(dir, name, DIR_FLAGS, Mode::empty()) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("opening result directory {name:?}")),
    }
}

fn regular(dir: &OwnedFd, name: &CStr) -> Result<bool> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(meta) => Ok(meta.st_nlink == 1 && FileType::from_raw_mode(meta.st_mode).is_file()),
        Err(Errno::NOENT) => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspecting result {name:?}")),
    }
}

fn generated_requirements(dir: &OwnedFd, expected: Option<u128>) -> Result<Option<bool>> {
    if !regular(dir, GENERATED)? {
        return Ok(None);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = openat(dir, GENERATED, flags, Mode::empty())?;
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

struct Stage {
    dir: OwnedFd,
    path: PathBuf,
    files: BTreeMap<String, PathBuf>,
}

impl Stage {
    fn new(root: &Path) -> Result<Self> {
        let path = root.join(".results");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = open(&path, DIR_FLAGS, Mode::empty())?;
        Ok(Self {
            dir,
            path,
            files: BTreeMap::new(),
        })
    }

    fn add(&mut self, from: &OwnedFd, basename: &CStr) -> Result<()> {
        if !regular(from, basename)? {
            return Ok(());
        }
        let name = basename
            .to_str()
            .context("build result basename is not UTF-8")?;
        validate_result_name(name)?;
        ensure!(
            !matches!(name, "logfile" | "meta"),
            "reserved build result basename {name}"
        );
        ensure!(
            !self.files.contains_key(name),
            "duplicate build result basename {name}"
        );

        // Move out of the guest tree, without following any symlink or copying
        // package data. Upload subsequently uses only paths in the staging dir.
        renameat(from, basename, &self.dir, basename)?;
        ensure!(regular(&self.dir, basename)?, "unsafe staged result {name}");
        self.files.insert(name.to_owned(), self.path.join(name));
        Ok(())
    }

    fn add_files(&mut self, dir: &OwnedFd) -> Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if [MARKER, GENERATED, c".kiwitree", c".", c".."].contains(&name) {
                continue;
            }
            self.add(dir, name)?;
        }
        Ok(())
    }

    fn add_named_dir(&mut self, dir: &OwnedFd, name: &CStr) -> Result<()> {
        if let Some(dir) = child_dir(dir, name)? {
            self.add_files(&dir)?;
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
            self.add_named_dir(dir, name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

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
            assert_eq!((result.outcome, result.drain), (outcome, drain), "{code:?}");
        }
    }

    #[test]
    fn collects_only_the_recipe_result_directories() -> Result<()> {
        for (kind, kept, ignored) in [
            (RecipeKind::Rpm, "RPMS/x86_64/test.rpm", "DEBS/test.deb"),
            (RecipeKind::Deb, "DEBS/test.deb", "RPMS/x86_64/test.rpm"),
            (
                RecipeKind::Deb,
                "SDEBS/test.dsc",
                "ARCHPKGS/test.pkg.tar.zst",
            ),
            (
                RecipeKind::Arch,
                "ARCHPKGS/test.pkg.tar.zst",
                "APKS/test.apk",
            ),
            (
                RecipeKind::Apk,
                "APKS/test.apk",
                "ARCHPKGS/test.pkg.tar.zst",
            ),
        ] {
            let root = tempfile::tempdir()?;
            let mount = vm::build_root(root.path(), VmType::Chroot);
            let packages = mount.join(RESULT_DIR);
            for artifact in [kept, ignored, "OTHER/common.txt"] {
                let path = packages.join(artifact);
                fs::create_dir_all(path.parent().context("fixture directory")?)?;
                fs::write(path, b"artifact")?;
            }
            let mut result = exit_result(Some(0), false);
            collect_files(&mount, kind, None, false, &mut result)?;
            assert!(result.files.contains_key("common.txt"));
            let basename = kept
                .rsplit('/')
                .next()
                .context("expected artifact basename")?;
            assert_eq!(fs::read(&result.files[basename])?, b"artifact", "{kept}");
            let ignored = ignored
                .rsplit('/')
                .next()
                .context("ignored artifact basename")?;
            assert!(!result.files.contains_key(ignored));
        }
        Ok(())
    }

    #[test]
    fn confines_chroot_topdir_and_excludes_links() -> Result<()> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let secret = outside.path().join("secret");
        fs::write(&secret, b"outside")?;

        let mount = vm::build_root(root.path(), VmType::Chroot);
        let topdir = mount.join("usr/src/packages");
        fs::create_dir_all(topdir.join("OTHER"))?;
        let packages = mount.join(RESULT_DIR);
        symlink("usr/src/packages", &packages)?;
        fs::write(topdir.join("good"), b"inside")?;
        symlink(&secret, topdir.join("bad"))?;
        fs::hard_link(&secret, topdir.join("OTHER/hard"))?;
        symlink(outside.path(), topdir.join("SRPMS"))?;

        let mut result = exit_result(Some(0), false);
        collect_files(&mount, RecipeKind::Rpm, None, false, &mut result)?;
        assert_eq!(
            result.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["good"]
        );

        fs::remove_file(&packages)?;
        symlink(outside.path(), &packages)?;
        assert!(result_dir(&mount).is_err());
        assert_eq!(fs::read(secret)?, b"outside");
        Ok(())
    }

    #[test]
    fn duplicate_flattened_basename_is_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mount = vm::build_root(root.path(), VmType::Chroot);
        let packages = mount.join(RESULT_DIR);
        for arch in ["x86_64", "noarch"] {
            let dir = packages.join("RPMS").join(arch);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("same.rpm"), arch)?;
        }
        let mut result = exit_result(Some(0), false);
        let error = collect_files(&mount, RecipeKind::Rpm, None, false, &mut result)
            .expect_err("duplicate result basenames must not overwrite each other");
        assert!(
            error
                .to_string()
                .contains("duplicate build result basename same.rpm")
        );
        assert!(result.files.is_empty());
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
            let mount = vm::build_root(root.path(), VmType::Chroot);
            let packages = mount.join(RESULT_DIR);
            fs::create_dir_all(packages.join("OTHER"))?;
            fs::write(packages.join("test.rpm"), b"package")?;
            fs::write(packages.join("OTHER/_generated_buildreqs"), contents)?;
            let mut result = exit_result(Some(0), false);
            let actual = collect_files(&mount, RecipeKind::Rpm, expected, false, &mut result);
            assert_eq!(
                actual.ok().map(|()| result.outcome),
                outcome,
                "{contents:?}"
            );
            if outcome == Some(JobOutcome::Genbuildreqs) {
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
            let mount = vm::build_root(root.path(), VmType::Chroot);
            let packages = mount.join(RESULT_DIR);
            fs::create_dir_all(packages.join("OTHER"))?;
            fs::write(packages.join("same_result_marker"), b"")?;
            fs::write(packages.join("OTHER/_statistics"), b"stat")?;
            fs::write(packages.join("test.rpm"), b"package")?;
            let result =
                collect(root.path(), VmType::Chroot, "test.spec", &info, code, false).await?;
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
        }
        Ok(())
    }
}
