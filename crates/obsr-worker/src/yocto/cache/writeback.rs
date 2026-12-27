use std::{
    collections::HashSet,
    fs::Permissions,
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::fs::{MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, Result};
use obsr_proto::worker::v1::YoctoTask;
use obsr_storage_client::{
    cache::{CacheClass, CacheKey, CacheMetadata},
    worker::{CacheClient, CacheError, CapabilitySource, DataPlaneError},
};
use rustix::{
    fs::{Dir, FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2},
    io::Errno,
};
use sha2::Digest as _;
use tempfile::TempPath;
use tokio::{
    fs::File,
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::mpsc,
    task::spawn_blocking,
};

use super::{CHUNK_BYTES, Hasher, READ_ONLY, domains, private_dir};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const CONFINED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const MAX_DEPTH: usize = 16;

/// Snapshot and publish finalized sstate objects, retaining successful and
/// immutable-conflict keys in `sent` across periodic sweeps of this job.
pub(in crate::yocto) async fn writeback(
    client: &CacheClient,
    cap: &impl CapabilitySource,
    task: &YoctoTask,
    work: &Path,
    spool: &Path,
    sent: &mut HashSet<String>,
    max_bytes: u64,
) -> Result<()> {
    let domain = domains(task)?[0];
    let work = open(work, DIR, Mode::empty()).context("open Yocto work directory")?;
    let Some(root) = confined_open(&work, Path::new("sstate-cache"), DIR)? else {
        return Ok(());
    };
    private_dir(spool)?;
    let root = Arc::new(root);
    let (tx, mut paths) = mpsc::channel(16);
    let scan_root = Arc::clone(&root);
    let scan = spawn_blocking(move || scan_paths(&scan_root, &tx));
    let mut buffer = vec![0; CHUNK_BYTES];
    let mut rejected = None;
    while let Some(path) = paths.recv().await {
        if sent.contains(&path) {
            continue;
        }
        let Ok(key) = CacheKey::new(domain, CacheClass::Sstate, &path) else {
            continue;
        };
        let Some((temp, metadata)) = stage(&root, &path, spool, max_bytes, &mut buffer).await?
        else {
            continue;
        };
        match client.create(&key, &metadata, cap, &temp).await {
            Ok(_) => {
                sent.insert(path);
            }
            Err(CacheError::Conflict) => {
                // A different representation already owns the immutable key.
                // Do not retry it or write it to another domain.
                tracing::debug!("Yocto sstate writeback found an immutable key conflict");
                sent.insert(path);
            }
            Err(error @ CacheError::Transfer(DataPlaneError::DigestMismatch)) => {
                // This is distinct from a conflict. Keep it unsent and let the
                // next sweep retry; it need not block other objects in this one.
                rejected.get_or_insert(error);
            }
            Err(error) => return Err(error).context("publish Yocto sstate object"),
        }
    }
    scan.await.context("join Yocto sstate directory scan")??;
    match rejected {
        Some(error) => Err(error).context("cachestore rejected the staged Yocto sstate digest"),
        None => Ok(()),
    }
}

fn confined_open(dir: &OwnedFd, path: &Path, flags: OFlags) -> Result<Option<OwnedFd>> {
    match openat2(dir, path, flags, Mode::empty(), CONFINED) {
        Ok(fd) => Ok(Some(fd)),
        Err(
            Errno::NOENT
            | Errno::NOTDIR
            | Errno::LOOP
            | Errno::XDEV
            | Errno::AGAIN
            | Errno::ACCESS
            | Errno::NAMETOOLONG,
        ) => {
            // The build can rename entries, remove them, or make them untraversable.
            Ok(None)
        }
        Err(error) => Err(error).context("open confined Yocto sstate path"),
    }
}

fn scan_paths(root: &OwnedFd, output: &mpsc::Sender<String>) -> Result<()> {
    let mut dirs = vec![Dir::read_from(root)?];
    let mut relative = PathBuf::new();
    while let Some(dir) = dirs.last_mut() {
        if output.is_closed() {
            return Ok(());
        }
        let Some(entry) = dir.read().transpose()? else {
            dirs.pop();
            relative.pop();
            continue;
        };
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if matches!(name, "." | "..") {
            continue;
        }
        relative.push(name);
        if is_sstate_file(name)
            && matches!(entry.file_type(), FileType::RegularFile | FileType::Unknown)
        {
            let Some(path) = relative.to_str() else {
                relative.pop();
                continue;
            };
            if output.blocking_send(path.to_owned()).is_err() {
                return Ok(());
            }
        } else if dirs.len() < MAX_DEPTH
            && matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            && let Some(fd) = confined_open(root, &relative, DIR)?
        {
            dirs.push(Dir::new(fd)?);
            continue;
        }
        relative.pop();
    }
    Ok(())
}

fn is_sstate_file(name: &str) -> bool {
    name.starts_with("sstate:")
        && (name.ends_with(".tar.zst") || name.ends_with(".tar.zst.siginfo"))
}

async fn stage(
    root: &OwnedFd,
    path: &str,
    spool: &Path,
    max_bytes: u64,
    buffer: &mut [u8],
) -> Result<Option<(TempPath, CacheMetadata)>> {
    let Some(fd) = confined_open(root, Path::new(path), OFlags::PATH | OFlags::CLOEXEC)? else {
        return Ok(None);
    };
    let stat = fstat(&fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() || stat.st_nlink != 1 {
        return Ok(None);
    }
    // Reopen the already-classified inode rather than opening an untrusted
    // name twice. In particular, a raced device or FIFO is never opened.
    let mut source = match open(
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => File::from_std(fd.into()),
        Err(Errno::ACCESS) => return Ok(None),
        Err(error) => return Err(error).context("read Yocto sstate file"),
    };
    let before = source.metadata().await?;
    if before.nlink() != 1 || before.len() > max_bytes {
        return Ok(None);
    }
    let temp = tempfile::NamedTempFile::new_in(spool)?;
    let mut snapshot = File::from_std(temp.reopen()?);
    let mut hash = Hasher::new();
    // Bound the read even if the file grows after fstat. Copy exactly the
    // observed size and then check metadata, including subsecond timestamps.
    let mut remaining = before.len();
    while remaining != 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        let n = source.read(&mut buffer[..limit]).await?;
        if n == 0 {
            return Ok(None);
        }
        snapshot.write_all(&buffer[..n]).await?;
        hash.update(&buffer[..n]);
        remaining -= n as u64;
    }
    let after = source.metadata().await?;
    if !same_version(&before, &after) {
        return Ok(None);
    }
    snapshot.flush().await?;
    snapshot
        .set_permissions(Permissions::from_mode(READ_ONLY))
        .await?;
    drop(snapshot);
    Ok(Some((
        temp.into_temp_path(),
        CacheMetadata {
            size: before.len(),
            sha256: hex::encode(hash.finalize()).try_into()?,
        },
    )))
}

fn same_version(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    before.len() == after.len()
        && after.nlink() == 1
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    #[tokio::test]
    async fn stages_a_distinct_read_only_inode_and_rejects_unsafe_sources() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("sstate");
        let spool = scratch.path().join("spool");
        fs::create_dir(&root)?;
        fs::create_dir(&spool)?;
        let path = root.join("ab/cd");
        fs::create_dir_all(&path)?;
        let source = path.join("sstate:pkg:arch.tar.zst");
        fs::write(&source, b"archive")?;
        symlink(&path, root.join("alias"))?;
        symlink(&source, path.join("sstate:link:arch.tar.zst"))?;
        let fd = open(&root, DIR, Mode::empty())?;
        let mut buffer = [0; 4];
        for rejected in [
            "ab/cd/sstate:link:arch.tar.zst",
            "alias/sstate:pkg:arch.tar.zst",
            "ab/cd",
        ] {
            assert!(
                stage(&fd, rejected, &spool, 1024, &mut buffer)
                    .await?
                    .is_none()
            );
        }
        let key = "ab/cd/sstate:pkg:arch.tar.zst";
        assert!(stage(&fd, key, &spool, 6, &mut buffer).await?.is_none());
        fs::hard_link(&source, scratch.path().join("hardlink"))?;
        assert!(stage(&fd, key, &spool, 7, &mut buffer).await?.is_none());
        fs::remove_file(scratch.path().join("hardlink"))?;
        let (snapshot, metadata) = stage(&fd, key, &spool, 7, &mut buffer)
            .await?
            .context("regular finalized archive should be staged")?;
        fs::write(source, b"too late")?;
        let staged: &Path = snapshot.as_ref();
        assert_eq!(fs::read(staged)?, b"archive");
        assert_eq!(fs::metadata(staged)?.mode() & 0o222, 0);
        assert_eq!(metadata.size, 7);
        assert_eq!(
            metadata.sha256.as_str(),
            hex::encode(Hasher::digest(b"archive"))
        );
        Ok(())
    }

    #[test]
    fn scans_only_archives_and_siginfo_without_traversing_links() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().join("sstate");
        let path = root.join("ab/cd");
        fs::create_dir_all(&path)?;
        let archive = "sstate:pkg:arch.tar.zst";
        let siginfo = format!("{archive}.siginfo");
        for name in [
            archive,
            &siginfo,
            &format!("{archive}.tmp"),
            "unrelated.tar.zst",
        ] {
            fs::write(path.join(name), b"data")?;
        }
        symlink(&path, root.join("elsewhere"))?;
        let (tx, mut rx) = mpsc::channel(8);
        scan_paths(&open(&root, DIR, Mode::empty())?, &tx)?;
        drop(tx);
        let mut found = Vec::new();
        while let Some(item) = rx.blocking_recv() {
            found.push(item);
        }
        found.sort_unstable();
        assert_eq!(
            found,
            [format!("ab/cd/{archive}"), format!("ab/cd/{siginfo}")]
        );
        Ok(())
    }
}
