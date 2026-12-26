// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::BTreeMap,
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
use crate::core::{validate_manifest, validate_output_name};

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
    let (rpm_name, package_roles) = match format {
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
            size_bytes != 0 && size_bytes == file.metadata()?.len(),
            "output file changed"
        );
        manifest.files.push(FileEntry {
            id: u64::try_from(index)? + 1,
            relative_name: name.clone(),
            size_bytes,
            sha256: sha.finalize().to_vec(),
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

#[derive(Clone, Copy)]
enum Layout {
    RpmNested,
    RpmFlat,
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
                Layout::RpmNested => {
                    let nested = openat(directory, name, dir_flags(), Mode::empty())?;
                    scan(&nested, Layout::RpmFlat, max_files, max_bytes, files)?;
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
