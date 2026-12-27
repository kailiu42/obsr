//! Private slot directories, space admission, and allocation accounting.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, ensure};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, fstatfs, fstatvfs, fsync,
    openat, openat2, statat, unlinkat,
};
use rustix::io::Errno;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const CONFINED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const XFS_MAGIC: u64 = 0x5846_5342;
// Linux reports the same superblock magic for ext2, ext3 and ext4. The
// filesystem type in mountinfo distinguishes ext4 from the older drivers.
const EXT_MAGIC: u64 = 0xef53;
const MAX_DEPTH: usize = 64;
const MARKER: &CStr = c".obsr-yocto";

/// Check unprivileged available blocks and inodes on a writable local workspace.
/// An unsupported filesystem or invalid workspace path is a configuration error.
pub(crate) fn check(path: &Path, charged_bytes: u64, reserve: u64, inodes: u64) -> Result<bool> {
    let dir = open_root(path).with_context(|| format!("opening workspace {}", path.display()))?;
    let magic = fstatfs(&dir)?.f_type as u64;
    ensure!(
        magic == XFS_MAGIC || (magic == EXT_MAGIC && mounted_as_ext4(&dir)?),
        "Yocto workspace {} must be on local XFS or ext4",
        path.display()
    );
    free_space(&dir, charged_bytes, reserve, inodes)
}

/// Check the reserve of a workspace whose filesystem has already been admitted.
pub(super) fn reserve_available(path: &Path, reserve: u64, inodes: u64) -> Result<bool> {
    free_space(&open_root(path)?, 0, reserve, inodes)
}

fn free_space(dir: &OwnedFd, charged_bytes: u64, reserve: u64, inodes: u64) -> Result<bool> {
    let stats = fstatvfs(dir)?;
    ensure!(
        !stats.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "Yocto workspace is on a read-only mount"
    );
    Ok(fits(
        stats.f_bavail.saturating_mul(stats.f_frsize),
        stats.f_favail,
        charged_bytes,
        reserve,
        inodes,
    ))
}

fn fits(available: u64, free_inodes: u64, charged: u64, reserve: u64, inodes: u64) -> bool {
    charged
        .checked_add(reserve)
        .is_some_and(|required| available >= required && free_inodes >= inodes)
}

fn open_root(path: &Path) -> rustix::io::Result<OwnedFd> {
    openat2(
        CWD,
        path,
        DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
}

fn mounted_as_ext4(dir: &OwnedFd) -> Result<bool> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", dir.as_raw_fd()))?;
    let id = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:\t"))
        .context("missing workspace mount ID")?;
    // Mount paths can be non-UTF-8 even though IDs and filesystem names are not.
    let mounts = fs::read("/proc/self/mountinfo")?;
    for line in mounts.split(|&byte| byte == b'\n') {
        if line.split(|&byte| byte == b' ').next() != Some(id.as_bytes()) {
            continue;
        }
        // Optional fields and paths can contain hyphens. Look for the exact separator.
        let fields = line
            .windows(3)
            .position(|bytes| bytes == b" - ")
            .map(|position| &line[position + 3..])
            .context("invalid workspace mountinfo entry")?;
        let name = fields
            .split(|&byte| byte == b' ')
            .next()
            .unwrap_or_default();
        return Ok(name == b"ext4");
    }
    anyhow::bail!("workspace mount ID is not in mountinfo")
}

/// Create one private directory atomically. Never reuse an existing slot.
pub(crate) fn create(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating private workspace {}", path.display()))?;
    let root = open_root(path)?;
    openat(
        &root,
        MARKER,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .context("marking the private Yocto workspace")?;
    fsync(&root).context("persisting the Yocto workspace marker")
}

/// Remove an empty or populated slot after its container has stopped.
pub(crate) fn cleanup(path: &Path) -> Result<()> {
    remove_slot(path).with_context(|| format!("removing workspace {}", path.display()))
}

fn remove_slot(path: &Path) -> Result<()> {
    let name = CString::new(
        path.file_name()
            .context("workspace must name a slot")?
            .as_encoded_bytes(),
    )?;
    let parent = path
        .parent()
        .context("workspace must have a parent directory")?;
    let parent = match open_root(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    }) {
        Ok(parent) => parent,
        Err(Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let root = match openat2(&parent, name.as_c_str(), DIRECTORY, Mode::empty(), CONFINED) {
        Ok(root) => root,
        Err(Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    match statat(&root, MARKER, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(marker) => ensure!(
            FileType::from_raw_mode(marker.st_mode).is_file()
                && marker.st_nlink == 1
                && marker.st_uid == rustix::process::geteuid().as_raw()
                && marker.st_size == 0,
            "invalid Yocto workspace marker"
        ),
        // A stopped worker may have died between mkdir and creating the marker.
        // Only remove an empty unmarked directory; never walk its contents.
        Err(Errno::NOENT) => {
            return unlinkat(&parent, name.as_c_str(), AtFlags::REMOVEDIR)
                .context("refusing to clean a nonempty unmarked Yocto workspace");
        }
        Err(error) => return Err(error.into()),
    }

    let mut dirs = vec![(name, Dir::new(root)?)];
    loop {
        let is_root = dirs.len() == 1;
        let Some((_, dir)) = dirs.last_mut() else {
            break;
        };
        if let Some(entry) = dir.read().transpose()? {
            let name = entry.file_name();
            if name == c"." || name == c".." || (is_root && name == MARKER) {
                continue;
            }
            let parent = dir.fd()?;
            // unlinkat without REMOVEDIR never follows symlinks. On Linux it
            // returns ISDIR for a child directory, which we then open confined.
            match unlinkat(parent, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => (),
                Err(Errno::ISDIR) => {
                    let child = cleanup_dir(&parent, name)?;
                    dirs.push((name.to_owned(), child));
                }
                Err(error) => return Err(error.into()),
            }
        } else if let Some((name, removed)) = dirs.pop() {
            if is_root {
                // Keep ownership provable if cleanup fails midway through.
                unlinkat(removed.fd()?, MARKER, AtFlags::empty())?;
            }
            let containing = dirs.last().map_or_else(
                || Ok(std::os::fd::AsFd::as_fd(&parent)),
                |(_, dir)| dir.fd(),
            )?;
            unlinkat(containing, name.as_c_str(), AtFlags::REMOVEDIR)?;
        }
    }
    Ok(())
}

fn cleanup_dir(parent: &impl std::os::fd::AsFd, name: &CStr) -> Result<Dir> {
    // A build may leave directories without owner write/search/read permission.
    // chmod via the pinned fd, not a runner-controlled path.
    let fd = openat2(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        CONFINED,
    )?;
    if fstat(&fd)?.st_mode & 0o700 != 0o700 {
        fs::set_permissions(
            format!("/proc/self/fd/{}", fd.as_raw_fd()),
            fs::Permissions::from_mode(0o700),
        )?;
    }
    Ok(Dir::new(openat(&fd, c".", DIRECTORY, Mode::empty())?)?)
}

/// Allocated bytes on the slot filesystem, including directories, without
/// following links or charging the same hardlinked inode twice.
pub(crate) fn usage(path: &Path) -> Result<u64> {
    usage_until(path, &AtomicBool::new(false))
}

pub(super) fn usage_until(path: &Path, cancel: &AtomicBool) -> Result<u64> {
    scan(path, cancel).with_context(|| format!("measuring workspace {}", path.display()))
}

fn scan(path: &Path, cancel: &AtomicBool) -> rustix::io::Result<u64> {
    let root = open_root(path)?;
    let mut blocks = allocated(&fstat(&root)?)?;
    let mut dirs = vec![Dir::new(root)?];
    let mut hardlinks = HashSet::new();
    while let Some(dir) = dirs.last_mut() {
        if cancel.load(Ordering::Relaxed) {
            return Err(Errno::CANCELED);
        }
        let Some(entry) = dir.read().transpose()? else {
            dirs.pop();
            continue;
        };
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let fd = match openat2(
            dir.fd()?,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            CONFINED,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::XDEV) => continue,
            Err(error) => return Err(error),
        };
        let stat = fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode).is_dir() {
            if dirs.len() >= MAX_DEPTH {
                return Err(Errno::OVERFLOW);
            }
            dirs.push(Dir::new(openat(&fd, c".", DIRECTORY, Mode::empty())?)?);
        } else if stat.st_nlink > 1 && !hardlinks.insert(stat.st_ino) {
            continue;
        }
        blocks = blocks
            .checked_add(allocated(&stat)?)
            .ok_or(Errno::OVERFLOW)?;
    }
    blocks.checked_mul(512).ok_or(Errno::OVERFLOW)
}

fn allocated(stat: &rustix::fs::Stat) -> rustix::io::Result<u64> {
    u64::try_from(stat.st_blocks).map_err(|_| Errno::OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn space_and_inodes_must_both_cover_reserves() {
        assert!(fits(20, 4, 15, 5, 4));
        assert!(!fits(19, 4, 15, 5, 4));
        assert!(!fits(20, 3, 15, 5, 4));
        assert!(!fits(u64::MAX, 4, u64::MAX, 1, 4));
    }

    #[test]
    fn workspace_uses_allocated_blocks_without_following_links() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("slot");
        create(&root)?;
        let sparse = root.join("sparse");
        let mut file = fs::File::create(&sparse)?;
        file.write_all(&[3; 8192])?;
        file.set_len(128 << 20)?;
        fs::hard_link(&sparse, root.join("alias"))?;
        let outside = temp.path().join("outside");
        fs::write(&outside, [3; 8192])?;
        let link = root.join("remote");
        symlink(&outside, &link)?;
        let blocks = fs::metadata(&root)?.blocks()
            + file.metadata()?.blocks()
            + fs::metadata(root.join(".obsr-yocto"))?.blocks()
            + fs::symlink_metadata(&link)?.blocks();
        assert_eq!(usage(&root)?, blocks * 512);
        assert!(check(&link, 0, 0, 0).is_err());
        cleanup(&root)?;
        cleanup(&root)?;
        assert_eq!(fs::metadata(outside)?.len(), 8192);
        Ok(())
    }

    #[test]
    fn cleanup_requires_ownership_and_handles_locked_down_children() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("slot");
        fs::create_dir(&root)?;
        let not_ours = root.join("unrelated");
        fs::write(&not_ours, b"preserve")?;
        assert!(cleanup(&root).is_err());
        assert_eq!(fs::read(&not_ours)?, b"preserve");
        fs::remove_file(not_ours)?;
        cleanup(&root)?;
        assert!(!root.exists());
        create(&root)?;
        let private = root.join("private");
        fs::create_dir(&private)?;
        fs::write(private.join("file"), b"allocated")?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000))?;
        cleanup(&root)?;
        assert!(!root.exists());
        Ok(())
    }
}
