// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::{Read, Seek},
    os::fd::AsFd,
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use md5::Md5;
use obsr_proto::builder::v1::{
    File as FileChunk, FileEntry, FileRole, Manifest, RecipeFormat, envelope::Body,
};
use rustix::fs::{Dir, FileType, Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};

use super::{Context, IO_BUFFER, alpine, arch as arch_packages, debian, rpm};
use crate::core::{
    PESIGN_HANDOFF_FEATURE, PESIGN_RECIPE, PESIGN_REPACKAGE_FEATURE, PESIGN_REQUEST_SUFFIX,
    validate_manifest, validate_output_name,
};

/// Verify staged products against the trusted recipe format and target architecture.
///
/// The receiver must already have checked the stream digests and stopped the
/// build. This independently checks package identities and declarations.
///
/// # Errors
/// Rejects unsupported formats, malformed packages and inconsistent manifests.
pub fn verify_artifacts(
    staging: &Path,
    manifest: &Manifest,
    format: RecipeFormat,
    arch: &str,
) -> Result<()> {
    match format {
        RecipeFormat::Rpm => rpm::verify_rpm_artifacts(staging, manifest),
        RecipeFormat::Debian | RecipeFormat::Arch | RecipeFormat::Alpine => {
            let dir = open(staging, dir_flags(), Mode::empty())?;
            let mut files = BTreeMap::new();
            for entry in &manifest.files {
                validate_output_name(&entry.relative_name)?;
                let file = regular_file(&dir, &entry.relative_name)?;
                ensure!(
                    file.metadata()?.len() == entry.size_bytes,
                    "invalid staged artifact size"
                );
                ensure!(
                    files.insert(entry.relative_name.clone(), file).is_none(),
                    "duplicate staged artifact"
                );
            }
            let roles = match format {
                RecipeFormat::Debian => debian::roles(&mut files, arch, || Ok(()))?,
                RecipeFormat::Arch => arch_packages::roles(&mut files, arch, || Ok(()))?,
                RecipeFormat::Alpine => alpine::roles(&mut files, arch, None, || Ok(()))?,
                _ => unreachable!("staged package format"),
            };
            for entry in &manifest.files {
                ensure!(
                    entry.role == roles[&entry.relative_name] as i32,
                    "staged artifact role disagrees with declarations: {}",
                    entry.relative_name
                );
            }
            Ok(())
        }
        _ => anyhow::bail!("unsupported staged artifact format"),
    }
}

/// Verify staged native PESIGN products after the stream and guest have stopped.
///
/// The first round may contain a complete BRP handoff alongside its RPMs.
/// The second round may contain only RPMs; its exact expected set is checked
/// separately against the trusted follow-up inputs by the caller.
///
/// # Errors
/// Rejects invalid files, package identities, roles and handoff inventories.
pub fn verify_pesign_artifacts(
    staging: &Path,
    manifest: &Manifest,
    arch: &str,
    repackage: bool,
) -> Result<()> {
    let directory = open(staging, dir_flags(), Mode::empty())?;
    let mut files = BTreeMap::new();
    for entry in &manifest.files {
        let name = &entry.relative_name;
        validate_output_name(name)?;
        let file = regular_file(&directory, name)?;
        ensure!(
            file.metadata()?.len() == entry.size_bytes,
            "invalid staged artifact size: {name}"
        );
        ensure!(
            files.insert(name.clone(), file).is_none(),
            "duplicate staged artifact: {name}"
        );
    }
    let roles = pesign_roles(&mut files, arch, repackage)?;
    for entry in &manifest.files {
        ensure!(
            entry.role == roles[&entry.relative_name] as i32,
            "staged PESIGN artifact role disagrees with its contents: {}",
            entry.relative_name
        );
    }
    Ok(())
}

pub(super) fn collect(
    context: &mut Context<'_>,
    credits: &super::Credits,
    alpine_expected: Option<&alpine::Expected>,
) -> Result<Manifest> {
    let limits = context
        .spec
        .spec()
        .limits
        .as_ref()
        .context("missing limits")?;
    let root = open(context.root, dir_flags(), Mode::empty())?;
    let top = openat(
        &root,
        rpm::RPM_TOPDIR.trim_start_matches('/'),
        dir_flags(),
        Mode::empty(),
    )?;
    let mut files = BTreeMap::new();
    let mut max_files = limits.max_output_files;
    let mut max_bytes = limits.max_output_bytes;
    let format = context.spec.spec().format();
    let features = &context.spec.spec().required_features;
    let requires = |feature: &str| features.iter().any(|name| name == feature);
    let repackage = requires(PESIGN_REPACKAGE_FEATURE);
    let handoff = requires(PESIGN_HANDOFF_FEATURE);
    let mut stage_two_inputs = HashMap::new();
    let (rpm_name, package_roles) = match format {
        RecipeFormat::Rpm if handoff || repackage => {
            let mut passthrough = BTreeSet::new();
            scan_pesign(
                &root,
                &top,
                repackage,
                &mut max_files,
                &mut max_bytes,
                &mut files,
                &mut passthrough,
            )?;
            if repackage {
                let spec = context.spec;
                let inputs = spec
                    .spec()
                    .inputs
                    .as_ref()
                    .context("missing PESIGN inputs")?;
                let objects: HashMap<_, _> = inputs
                    .objects
                    .iter()
                    .map(|blob| (blob.id, blob.sha256.as_slice()))
                    .collect();
                stage_two_inputs.extend(
                    spec.sources()
                        .iter()
                        .filter(|item| item.name.ends_with(".rpm"))
                        .map(|item| {
                            let name = item.name.as_str();
                            (name, (objects[&item.object_id], passthrough.contains(name)))
                        }),
                );
                ensure!(
                    files.len() == stage_two_inputs.len(),
                    "PESIGN output RPM inventory differs from the leased inputs"
                );
            }
            let roles = pesign_roles(&mut files, &context.spec.spec().target_arch, repackage)?;
            (None, roles)
        }
        RecipeFormat::Rpm => {
            let srpms = openat(&top, "SRPMS", dir_flags(), Mode::empty())?;
            scan(
                &srpms,
                Layout::RpmFlat,
                &mut max_files,
                &mut max_bytes,
                &mut files,
            )?;
            ensure!(
                files.len() == 1,
                "build must generate exactly one source RPM"
            );
            let name = rpm::package_name(files.values_mut().next().context("missing source RPM")?)?;
            let rpms = openat(&top, "RPMS", dir_flags(), Mode::empty())?;
            scan(
                &rpms,
                Layout::RpmNested,
                &mut max_files,
                &mut max_bytes,
                &mut files,
            )?;
            (Some(name), BTreeMap::new())
        }
        RecipeFormat::Debian => {
            let debs = openat(&top, "DEBS", dir_flags(), Mode::empty())?;
            scan(
                &debs,
                Layout::Debian,
                &mut max_files,
                &mut max_bytes,
                &mut files,
            )?;
            let roles = debian::roles(&mut files, &context.spec.spec().target_arch, || {
                context.check_running()?;
                context.heartbeat()
            })?;
            (None, roles)
        }
        RecipeFormat::Arch => {
            let packages = openat(&top, "ARCHPKGS", dir_flags(), Mode::empty())?;
            let roles = (|| {
                scan(
                    &packages,
                    Layout::Arch,
                    &mut max_files,
                    &mut max_bytes,
                    &mut files,
                )?;
                arch_packages::roles(&mut files, &context.spec.spec().target_arch, || {
                    context.check_running()?;
                    context.heartbeat()
                })
            })()
            .inspect_err(|_| {
                context.report.outcome = obsr_proto::builder::v1::Outcome::RecipeFailure as i32
            })?;
            (None, roles)
        }
        RecipeFormat::Alpine => {
            let arch = &context.spec.spec().target_arch;
            let roles = (|| {
                let packages = openat(&top, "APKS", dir_flags(), Mode::empty())?;
                for entry in Dir::read_from(&packages)? {
                    let entry = entry?;
                    let name = entry.file_name().to_bytes();
                    if !matches!(name, b"." | b"..") {
                        ensure!(
                            name == arch.as_bytes() && entry.file_type() == FileType::Directory,
                            "unexpected entry in Alpine output root"
                        );
                    }
                }
                let packages = openat(&packages, arch.as_str(), dir_flags(), Mode::empty())?;
                scan(
                    &packages,
                    Layout::Alpine,
                    &mut max_files,
                    &mut max_bytes,
                    &mut files,
                )?;
                let expected = alpine_expected.context("missing Alpine package declarations")?;
                alpine::roles(&mut files, arch, Some(expected), || {
                    context.check_running()?;
                    context.heartbeat()
                })
            })()
            .inspect_err(|_| {
                context.report.outcome = obsr_proto::builder::v1::Outcome::RecipeFailure as i32
            })?;
            (None, roles)
        }
        _ => unreachable!("validated recipe format"),
    };
    let mut manifest = Manifest {
        files: Vec::with_capacity(files.len()),
    };
    let mut buffer = [0; IO_BUFFER];
    for (index, (name, file)) in files.iter_mut().enumerate() {
        context.check_running()?;
        file.rewind()?;
        let role = if let Some(main) = &rpm_name {
            let role = rpm::artifact_role(file, main)?;
            ensure!(
                role != FileRole::SourcePackage
                    || name.ends_with(".src.rpm")
                    || name.ends_with(".nosrc.rpm"),
                "incorrect source RPM artifact"
            );
            role
        } else {
            package_roles[name]
        };
        let mut sha = Sha256::new();
        let mut md5 = Md5::new();
        let mut size_bytes = 0_u64;
        loop {
            context.check_running()?;
            context.heartbeat()?;
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            sha.update(&buffer[..n]);
            md5.update(&buffer[..n]);
            size_bytes += n as u64;
        }
        ensure!(
            (size_bytes != 0 || (handoff && optional_empty_pesign_handoff(name)))
                && size_bytes == file.metadata()?.len(),
            "output file changed"
        );
        let sha256 = sha.finalize();
        if repackage {
            let &(original, copied) = stage_two_inputs
                .get(name.as_str())
                .with_context(|| format!("unexpected PESIGN output RPM {name}"))?;
            check_repackage_digest(name, sha256.as_slice(), original, copied)?;
        }
        manifest.files.push(FileEntry {
            id: u64::try_from(index)? + 1,
            relative_name: name.clone(),
            size_bytes,
            sha256: sha256.to_vec(),
            md5: md5.finalize().to_vec(),
            role: role as i32,
        });
        file.rewind()?;
    }
    validate_manifest(&manifest, limits.max_output_bytes, limits.max_output_files)?;
    let seq = context.wire.send(Body::Manifest(manifest.clone()))?;
    for (entry, file) in manifest.files.iter().zip(files.values_mut()) {
        let mut offset = 0;
        while offset < entry.size_bytes {
            context.heartbeat()?;
            let len = usize::try_from((entry.size_bytes - offset).min(buffer.len() as u64))?;
            wait_for(context, || {
                credits.file_end(entry.id) >= offset + len as u64
            })?;
            file.read_exact(&mut buffer[..len])?;
            context.send_data(Body::File(FileChunk {
                id: entry.id,
                offset,
                data: buffer[..len].to_vec(),
            }))?;
            offset += len as u64;
        }
    }
    wait_for(context, || {
        credits.verified.load(std::sync::atomic::Ordering::Acquire) != 0
    })?;
    ensure!(
        credits.verified.load(std::sync::atomic::Ordering::Acquire) == seq,
        "verification acknowledgment is for a different manifest"
    );
    Ok(manifest)
}

pub(super) fn wait_for(context: &mut Context<'_>, ready: impl Fn() -> bool) -> Result<()> {
    while !ready() {
        context.check_running()?;
        context.heartbeat()?;
        std::thread::sleep(Duration::from_millis(10));
    }
    context.check_running()
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn check_repackage_digest(name: &str, actual: &[u8], original: &[u8], copied: bool) -> Result<()> {
    ensure!(
        (actual == original) == copied,
        "PESIGN passthrough changed or rebuilt RPM was not changed: {name}"
    );
    Ok(())
}

fn scan_pesign(
    root: &impl AsFd,
    top: &impl AsFd,
    repackage: bool,
    max_files: &mut u32,
    max_bytes: &mut u64,
    files: &mut BTreeMap<String, File>,
    passthrough: &mut BTreeSet<String>,
) -> Result<()> {
    fn optional_dir(parent: &impl AsFd, name: &str) -> Result<Option<std::os::fd::OwnedFd>> {
        match openat(parent, name, dir_flags(), Mode::empty()) {
            Ok(directory) => Ok(Some(directory)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("open PESIGN output directory {name}"))
            }
        }
    }

    // A separate rpm invocation may use Leap's conventional %_topdir instead
    // of the one overridden on the outer rpmbuild command line.
    let mut leap = None;
    if let Some(usr) = optional_dir(root, "usr")?
        && let Some(src) = optional_dir(&usr, "src")?
    {
        leap = optional_dir(&src, "packages")?;
    }
    let other = if repackage {
        Layout::PesignBinary
    } else {
        Layout::PesignHandoff
    };
    for (directory, layout) in [("SRPMS", Layout::PesignSource), ("OTHER", other)] {
        if let Some(dir) = optional_dir(top, directory)? {
            scan(&dir, layout, max_files, max_bytes, files)?;
        }
        if let Some(leap) = &leap
            && let Some(dir) = optional_dir(leap, directory)?
        {
            scan(&dir, layout, max_files, max_bytes, files)?;
        }
    }
    if repackage {
        passthrough.extend(files.keys().cloned());
    }
    let previous = files.len();
    // Separate pass so a missing to-be-signed RPM is never filled in from
    // SOURCES and cross-tree duplicates fail instead of replacing an artifact.
    if let Some(dir) = optional_dir(top, "RPMS")? {
        scan(&dir, Layout::PesignNested, max_files, max_bytes, files)?;
    }
    if let Some(leap) = &leap
        && let Some(dir) = optional_dir(leap, "RPMS")?
    {
        scan(&dir, Layout::PesignNested, max_files, max_bytes, files)?;
    }
    ensure!(files.len() > previous, "missing rebuilt PESIGN binary RPMs");
    Ok(())
}

fn pesign_request(name: &str) -> bool {
    name.strip_suffix(PESIGN_REQUEST_SUFFIX)
        .is_some_and(|stem| !stem.is_empty())
}

fn optional_empty_pesign_handoff(name: &str) -> bool {
    name.ends_with("rpmlintrc") || name == "pesign-spec-macros"
}

fn pesign_handoff(name: &str) -> bool {
    !name.chars().any(char::is_whitespace)
        && (pesign_request(name)
            || optional_empty_pesign_handoff(name)
            || matches!(
                name,
                PESIGN_RECIPE | "pesign-repackage.changes" | "source_files.cpio"
            ))
}

fn pesign_roles(
    files: &mut BTreeMap<String, File>,
    arch: &str,
    repackage: bool,
) -> Result<BTreeMap<String, FileRole>> {
    let mut roles = BTreeMap::new();
    let mut sources = BTreeSet::new();
    let mut source_count = 0;
    let mut native = Vec::new();
    let mut requests = 0;
    let mut sidecars = 0;
    for (name, file) in files {
        if name.ends_with(".rpm") {
            let meta = rpm::pesign_rpm(file, name)?;
            if meta.is_source_package() {
                sources.insert(meta.get_name()?.to_owned());
                source_count += 1;
                roles.insert(name.clone(), FileRole::SourcePackage);
            } else {
                let rpm_arch = meta.get_arch()?;
                if rpm_arch == arch || rpm_arch == "noarch" {
                    native.push((name.as_str(), meta.get_name()?.to_owned()));
                }
                roles.insert(name.clone(), FileRole::Package);
            }
        } else {
            ensure!(
                !repackage && pesign_handoff(name),
                "unexpected PESIGN sidecar {name}"
            );
            ensure!(
                file.metadata()?.len() > 0 || optional_empty_pesign_handoff(name),
                "empty PESIGN sidecar {name}"
            );
            requests += usize::from(pesign_request(name));
            sidecars += 1;
            roles.insert(name.clone(), FileRole::Auxiliary);
        }
    }
    if !repackage {
        ensure!(
            source_count == 1,
            "PESIGN handoff requires exactly one source RPM"
        );
        ensure!(
            sidecars == 0
                || (requests > 0
                    && roles.contains_key(PESIGN_RECIPE)
                    && roles.contains_key("pesign-repackage.changes")),
            "incomplete PESIGN handoff"
        );
    }
    let mut main = false;
    for (filename, package) in &native {
        if sources.contains(package) {
            roles.insert((*filename).to_owned(), FileRole::MainPackage);
            main = true;
        }
    }
    if !main
        && repackage
        && let Some((filename, _)) = native.first()
    {
        roles.insert((*filename).to_owned(), FileRole::MainPackage);
        main = true;
    }
    ensure!(main, "missing native PESIGN main RPM");
    Ok(roles)
}

#[derive(Clone, Copy)]
enum Layout {
    RpmNested,
    RpmFlat,
    PesignNested,
    PesignSource,
    PesignBinary,
    PesignHandoff,
    Debian,
    Arch,
    Alpine,
}

fn scan(
    directory: &impl AsFd,
    layout: Layout,
    max_files: &mut u32,
    max_bytes: &mut u64,
    files: &mut BTreeMap<String, File>,
) -> Result<()> {
    let iter = Dir::read_from(directory)?;
    let mut entries_left = u64::from(*max_files) + 64;
    for entry in iter {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        entries_left = entries_left
            .checked_sub(1)
            .context("too many entries in output directory")?;
        if entry.file_type() == FileType::Directory {
            match layout {
                Layout::RpmNested | Layout::PesignNested => {
                    let nested = openat(directory, name, dir_flags(), Mode::empty())?;
                    let flat = match layout {
                        Layout::PesignNested => Layout::PesignBinary,
                        _ => Layout::RpmFlat,
                    };
                    scan(&nested, flat, max_files, max_bytes, files)?;
                    continue;
                }
                Layout::Debian if name.to_bytes() == debian::WORK_TREE.as_bytes() => continue,
                _ => {}
            }
        }
        ensure!(
            entry.file_type() == FileType::RegularFile,
            "non-regular output entry"
        );
        let filename = name.to_str()?;
        validate_output_name(filename)?;
        match layout {
            Layout::RpmNested | Layout::RpmFlat => {
                ensure!(
                    filename.ends_with(".rpm"),
                    "unexpected RPM output extension"
                );
            }
            Layout::PesignNested | Layout::PesignBinary => {
                ensure!(
                    filename.ends_with(".rpm")
                        && !filename.ends_with(".src.rpm")
                        && !filename.ends_with(".nosrc.rpm"),
                    "unexpected PESIGN binary RPM output {filename}"
                );
            }
            Layout::PesignSource => {
                ensure!(
                    filename.ends_with(".src.rpm") || filename.ends_with(".nosrc.rpm"),
                    "unexpected PESIGN source RPM output {filename}"
                );
            }
            Layout::PesignHandoff => {
                ensure!(
                    pesign_handoff(filename),
                    "unexpected PESIGN handoff output {filename}"
                );
            }
            Layout::Alpine => {
                ensure!(
                    filename.ends_with(".apk"),
                    "unexpected Alpine output extension"
                );
            }
            Layout::Debian | Layout::Arch => {}
        }
        *max_files = max_files
            .checked_sub(1)
            .context("too many output artifacts")?;
        let file = regular_file(directory, filename)?;
        *max_bytes = max_bytes
            .checked_sub(file.metadata()?.len())
            .context("output byte budget exceeded")?;
        ensure!(
            files.insert(filename.into(), file).is_none(),
            "duplicate output artifact"
        );
    }
    Ok(())
}

fn regular_file(directory: &impl AsFd, name: &str) -> Result<File> {
    let file = File::from(openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let actual = file.metadata()?;
    ensure!(
        actual.is_file() && actual.nlink() == 1,
        "output must be a regular inode with one name"
    );
    Ok(file)
}

#[cfg(test)]
#[test]
fn debian_output_rejects_a_directory_other_than_the_work_tree() -> Result<()> {
    let output = tempfile::tempdir()?;
    std::fs::create_dir(output.path().join(debian::WORK_TREE))?;
    std::fs::create_dir(output.path().join(".cache"))?;
    let directory = open(output.path(), dir_flags(), Mode::empty())?;
    let error = scan(
        &directory,
        Layout::Debian,
        &mut 10,
        &mut 4096,
        &mut BTreeMap::new(),
    )
    .expect_err("an unexpected subdirectory is not an artifact");
    assert_eq!(error.to_string(), "non-regular output entry");
    Ok(())
}

#[cfg(test)]
#[test]
fn alpine_output_rejects_signing_files_index_and_package_symlinks() -> Result<()> {
    for (name, symlink, diagnostic) in [
        ("private.rsa", false, "extension"),
        ("public.rsa.pub", false, "extension"),
        ("APKINDEX.tar.gz", false, "extension"),
        ("example-1-r0.apk", true, "non-regular output"),
    ] {
        let output = tempfile::tempdir()?;
        if symlink {
            std::os::unix::fs::symlink("missing", output.path().join(name))?;
        } else {
            File::create(output.path().join(name))?;
        }
        let directory = open(output.path(), dir_flags(), Mode::empty())?;
        let error = scan(
            &directory,
            Layout::Alpine,
            &mut 10,
            &mut 4096,
            &mut BTreeMap::new(),
        )
        .expect_err("only ordinary APK files can be staged");
        assert!(error.to_string().contains(diagnostic), "{error:#}");
    }
    Ok(())
}

#[cfg(test)]
mod pesign_tests {
    use std::{fs, path::Path};

    use super::*;

    const MAIN: &str = "obsr-repostore-fixture-1-1.noarch.rpm";
    const EXEMPT: &str = "compat-alt-b-1-1.noarch.rpm";
    const SOURCE: &str = "obsr-repostore-fixture-1-1.src.rpm";
    const REQUEST: &str = "obsr-repostore-fixture.cpio.rsasign";

    fn put(base: &Path, name: &str, bytes: &[u8]) -> Result<()> {
        let file = base.join(name);
        fs::create_dir_all(file.parent().context("test output parent")?)?;
        Ok(fs::write(file, bytes)?)
    }

    fn gather(
        root: &Path,
        repackage: bool,
        mut max_files: u32,
        mut max_bytes: u64,
    ) -> Result<(BTreeMap<String, File>, BTreeSet<String>)> {
        let directory = open(root, dir_flags(), Mode::empty())?;
        let top = openat(&directory, "obsr-build", dir_flags(), Mode::empty())?;
        let mut files = BTreeMap::new();
        let mut passthrough = BTreeSet::new();
        scan_pesign(
            &directory,
            &top,
            repackage,
            &mut max_files,
            &mut max_bytes,
            &mut files,
            &mut passthrough,
        )?;
        Ok((files, passthrough))
    }

    const BINARY: &[u8] = include_bytes!("../../../obsr-repostore/tests/data/fixture-1.rpm");
    const EXEMPT_BINARY: &[u8] = include_bytes!(
        "../../../obsr-compat-qa/scenarios/p1/data/buildinfo/fixtures/compat-alt-b-1-1.noarch.rpm"
    );

    fn source() -> &'static [u8] {
        include_bytes!("../../../obsr-publisher/tests/data/main.src.rpm")
    }

    #[test]
    fn leap_handoff_layouts_share_output_limits_and_reject_incomplete_products() -> Result<()> {
        for top in ["obsr-build", "usr/src/packages"] {
            let root = tempfile::tempdir()?;
            let root = root.path();
            put(root, &format!("obsr-build/RPMS/noarch/{MAIN}"), BINARY)?;
            put(root, &format!("obsr-build/SRPMS/{SOURCE}"), source())?;
            put(root, &format!("{top}/OTHER/{REQUEST}"), b"request")?;
            put(root, &format!("{top}/OTHER/{PESIGN_RECIPE}"), b"recipe")?;
            put(
                root,
                &format!("{top}/OTHER/pesign-repackage.changes"),
                b"changes",
            )?;
            put(root, &format!("{top}/OTHER/pesign-spec-macros"), b"")?;
            let size = (BINARY.len() + source().len() + 7 + 6 + 7) as u64;

            let (mut files, _) = gather(root, false, 6, size)?;
            let roles = pesign_roles(&mut files, "x86_64", false)?;
            assert_eq!(roles[MAIN], FileRole::MainPackage);
            assert_eq!(roles[SOURCE], FileRole::SourcePackage);
            assert_eq!(roles[REQUEST], FileRole::Auxiliary);
            assert!(gather(root, false, 5, size).is_err());
            assert!(gather(root, false, 6, size - 1).is_err());

            fs::remove_file(root.join(format!("{top}/OTHER/{REQUEST}")))?;
            let (mut files, _) = gather(root, false, 6, size)?;
            let error = pesign_roles(&mut files, "x86_64", false)
                .expect_err("a recipe alone is not a signing handoff");
            assert!(error.to_string().contains("incomplete PESIGN handoff"));
        }
        Ok(())
    }

    #[test]
    fn repackage_exports_only_products_and_preserves_recipe_copies() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let original = b"original RPM bytes";
        let rebuilt = format!("obsr-build/RPMS/noarch/{MAIN}");
        put(root, &rebuilt, BINARY)?;
        put(root, &format!("obsr-build/SRPMS/{SOURCE}"), source())?;
        put(
            root,
            &format!("usr/src/packages/OTHER/{EXEMPT}"),
            EXEMPT_BINARY,
        )?;
        put(root, &format!("obsr-build/SOURCES/{MAIN}"), original)?;
        put(
            root,
            &format!("obsr-build/SOURCES/{REQUEST}.sig"),
            b"signature",
        )?;

        let size = (BINARY.len() + source().len() + EXEMPT_BINARY.len()) as u64;
        let (mut files, passthrough) = gather(root, true, 3, size)?;
        assert!(gather(root, true, 2, size).is_err());
        assert!(gather(root, true, 3, size - 1).is_err());
        assert_eq!(passthrough, BTreeSet::from([EXEMPT.into(), SOURCE.into()]));
        let roles = pesign_roles(&mut files, "x86_64", true)?;
        assert_eq!(roles[MAIN], FileRole::MainPackage);
        assert_eq!(roles[EXEMPT], FileRole::Package);
        let expected = Sha256::digest(original);
        let signed = Sha256::digest(BINARY);
        assert!(check_repackage_digest(MAIN, &signed, &expected, false).is_ok());
        assert!(check_repackage_digest(MAIN, &expected, &expected, false).is_err());
        let exempt_digest = Sha256::digest(EXEMPT_BINARY);
        assert!(check_repackage_digest(EXEMPT, &exempt_digest, &exempt_digest, true).is_ok());
        assert!(check_repackage_digest(EXEMPT, &signed, &exempt_digest, true).is_err());

        fs::remove_file(root.join(rebuilt))?;
        let error = gather(root, true, 3, size)
            .expect_err("the unsigned SOURCES copy is not a rebuilt RPM");
        assert!(
            error
                .to_string()
                .contains("missing rebuilt PESIGN binary RPMs")
        );
        Ok(())
    }

    #[test]
    fn host_rejects_mislabeled_or_recursive_pesign_products() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        put(root, MAIN, BINARY)?;
        let mut manifest = Manifest {
            files: vec![FileEntry {
                relative_name: MAIN.into(),
                size_bytes: BINARY.len() as u64,
                role: FileRole::MainPackage as i32,
                ..Default::default()
            }],
        };
        verify_pesign_artifacts(root, &manifest, "x86_64", true)?;
        manifest.files[0].role = FileRole::Auxiliary as i32;
        assert!(verify_pesign_artifacts(root, &manifest, "x86_64", true).is_err());
        manifest.files[0].role = FileRole::MainPackage as i32;
        put(root, REQUEST, b"request")?;
        manifest.files.push(FileEntry {
            relative_name: REQUEST.into(),
            size_bytes: 7,
            role: FileRole::Auxiliary as i32,
            ..Default::default()
        });
        assert!(verify_pesign_artifacts(root, &manifest, "x86_64", true).is_err());
        assert!(verify_artifacts(root, &manifest, RecipeFormat::Rpm, "x86_64").is_err());
        Ok(())
    }

    #[test]
    fn host_accepts_handoff_auxiliary_files_only_with_the_pesign_policy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let mut manifest = Manifest::default();
        for (name, bytes, role) in [
            (MAIN, BINARY, FileRole::MainPackage),
            (SOURCE, source(), FileRole::SourcePackage),
            (REQUEST, b"request", FileRole::Auxiliary),
            (PESIGN_RECIPE, b"recipe", FileRole::Auxiliary),
            ("pesign-repackage.changes", b"changes", FileRole::Auxiliary),
        ] {
            put(root, name, bytes)?;
            manifest.files.push(FileEntry {
                relative_name: name.into(),
                size_bytes: bytes.len() as u64,
                role: role as i32,
                ..Default::default()
            });
        }
        verify_pesign_artifacts(root, &manifest, "x86_64", false)?;
        assert!(verify_artifacts(root, &manifest, RecipeFormat::Rpm, "x86_64").is_err());
        assert!(verify_pesign_artifacts(root, &manifest, "x86_64", true).is_err());
        Ok(())
    }
}
