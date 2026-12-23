// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::File,
    io::{Read, Seek},
    os::unix::fs::MetadataExt,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use md5::Md5;
use obsr_proto::builder::v1::{File as FileChunk, FileEntry, FileRole, Manifest, envelope::Body};
use rustix::fs::{Dir, FileType, Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};

use super::{Context, IO_BUFFER, rpm};
use crate::core::validate_manifest;

struct Candidate {
    name: String,
    file: File,
}

pub(super) fn collect(context: &mut Context<'_>, credits: &super::Credits) -> Result<Manifest> {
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
    let mut files = Vec::new();
    let mut max_files = limits.max_output_files;
    let mut max_bytes = limits.max_output_bytes;
    let srpms = openat(&top, "SRPMS", dir_flags(), Mode::empty())?;
    scan(&srpms, false, &mut max_files, &mut max_bytes, &mut files)?;
    ensure!(
        files.len() == 1,
        "build must generate exactly one source RPM"
    );
    let name = rpm::package_name(&mut files[0].file)?;
    let rpms = openat(&top, "RPMS", dir_flags(), Mode::empty())?;
    scan(&rpms, true, &mut max_files, &mut max_bytes, &mut files)?;
    files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let mut manifest = Manifest {
        files: Vec::with_capacity(files.len()),
    };
    let mut buffer = [0; IO_BUFFER];
    for (index, candidate) in files.iter_mut().enumerate() {
        context.check_running()?;
        candidate.file.rewind()?;
        let role = rpm::artifact_role(&mut candidate.file, &name)?;
        ensure!(
            role != FileRole::SourcePackage
                || candidate.name.ends_with(".src.rpm")
                || candidate.name.ends_with(".nosrc.rpm"),
            "incorrect source RPM artifact"
        );
        candidate.file.rewind()?;
        let mut sha = Sha256::new();
        let mut md5 = Md5::new();
        let mut size_bytes = 0_u64;
        loop {
            context.check_running()?;
            context.heartbeat()?;
            let n = candidate.file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            sha.update(&buffer[..n]);
            md5.update(&buffer[..n]);
            size_bytes += n as u64;
        }
        ensure!(
            size_bytes != 0 && size_bytes == candidate.file.metadata()?.len(),
            "output file changed"
        );
        manifest.files.push(FileEntry {
            id: u64::try_from(index)? + 1,
            relative_name: candidate.name.clone(),
            size_bytes,
            sha256: sha.finalize().to_vec(),
            md5: md5.finalize().to_vec(),
            role: role as i32,
        });
        candidate.file.rewind()?;
    }
    validate_manifest(&manifest, limits.max_output_bytes, limits.max_output_files)?;
    let seq = context.wire.send(Body::Manifest(manifest.clone()))?;
    for (entry, candidate) in manifest.files.iter().zip(&mut files) {
        let mut offset = 0;
        while offset < entry.size_bytes {
            context.heartbeat()?;
            let len = usize::try_from((entry.size_bytes - offset).min(buffer.len() as u64))?;
            wait_for(context, || {
                credits.file_end(entry.id) >= offset + len as u64
            })?;
            candidate.file.read_exact(&mut buffer[..len])?;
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

fn scan(
    directory: &impl std::os::fd::AsFd,
    allow_subdir: bool,
    max_files: &mut u32,
    max_bytes: &mut u64,
    files: &mut Vec<Candidate>,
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
        if entry.file_type() == FileType::Directory && allow_subdir {
            let nested = openat(directory, name, dir_flags(), Mode::empty())?;
            scan(&nested, false, max_files, max_bytes, files)?;
            continue;
        }
        ensure!(
            entry.file_type() == FileType::RegularFile,
            "non-regular output entry"
        );
        let filename = name.to_str()?;
        ensure!(filename.ends_with(".rpm"), "unexpected output extension");
        *max_files = max_files
            .checked_sub(1)
            .context("too many output artifacts")?;
        let file = File::from(openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let actual = file.metadata()?;
        ensure!(
            actual.is_file() && actual.nlink() == 1,
            "output must be an unlinked regular inode"
        );
        *max_bytes = max_bytes
            .checked_sub(actual.len())
            .context("output byte budget exceeded")?;
        files.push(Candidate {
            name: filename.into(),
            file,
        });
    }
    Ok(())
}
