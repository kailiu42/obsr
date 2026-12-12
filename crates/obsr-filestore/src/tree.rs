//! Confined publication and enumeration of directories and hard links.

use std::os::fd::OwnedFd;
use std::time::{Duration, SystemTime};

use rustix::fs::{self, AtFlags, Dev, Dir, FileType, RenameFlags, Stat};

use crate::volume::{
    StageEntry, StageKind, blocking, check_destination, clear_directory, dot_entry, entry_stat,
    new_directory, open_child, open_regular,
};
use crate::{StoreError, Volume, VolumePath};

/// A direct child directory on the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDirectory {
    /// UTF-8 basename relative to the enumerated directory.
    pub name: String,
    /// Modification time of the directory entry's inode.
    pub mtime: SystemTime,
}

/// Aggregate usage of the regular files in a tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeUsage {
    /// Number of regular file paths.
    pub files: usize,
    /// Sum of file lengths.
    pub bytes: u64,
}

impl Volume {
    /// Checks whether a directory exists without following symlinks.
    ///
    /// # Errors
    ///
    /// Fails if a component has an unexpected type or the filesystem cannot be read.
    pub async fn tree_exists(&self, path: &VolumePath) -> Result<bool, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            match volume.open_directory(Some(path.as_str())) {
                Ok(_) => Ok(true),
                Err(StoreError::NotFound) => Ok(false),
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// Returns the current directory modification time, or `None` if absent.
    ///
    /// # Errors
    ///
    /// Fails if a component has an unexpected type or cannot be read.
    pub async fn tree_mtime(&self, path: &VolumePath) -> Result<Option<SystemTime>, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            match volume.open_directory(Some(path.as_str())) {
                Ok(dir) => Ok(Some(stat_mtime(&fs::fstat(dir)?)?)),
                Err(StoreError::NotFound) => Ok(None),
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// Syncs a directory and the parent that names it.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be reached safely or either sync fails.
    pub async fn sync_tree(&self, path: &VolumePath) -> Result<(), StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            let dir = open_child(&parent, name, volume.0.device)?;
            fs::fsync(dir)?;
            fs::fsync(parent)?;
            Ok(())
        })
        .await
    }

    /// Creates a directory and any missing ancestors, syncing newly created names.
    ///
    /// # Errors
    ///
    /// Fails if a component has an unexpected type or the directory cannot be created.
    pub async fn ensure_tree(&self, path: &VolumePath) -> Result<(), StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let parent = volume.ensure_parent(&path)?;
            let name = path.split_parent().1;
            match open_child(&parent, name, volume.0.device) {
                Ok(_) => Ok(()),
                Err(StoreError::NotFound) => {
                    new_directory(&parent, name)?;
                    fs::fsync(parent)?;
                    Ok(())
                }
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// Lists direct child directories in name order, ignoring regular files.
    ///
    /// # Errors
    ///
    /// Fails if the directory is missing, an entry is neither a regular file nor
    /// a directory, or a directory basename is not valid UTF-8.
    pub async fn list_directories(
        &self,
        path: &VolumePath,
    ) -> Result<Vec<TreeDirectory>, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            let dir = volume.open_directory(Some(path.as_str()))?;
            let mut result = Vec::new();
            for entry in Dir::read_from(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if dot_entry(name) {
                    continue;
                }
                let stat = entry_stat(&dir, name, volume.0.device)?;
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Directory => result.push(TreeDirectory {
                        name: name.to_str().map_err(|_| StoreError::InvalidPath)?.into(),
                        mtime: stat_mtime(&stat)?,
                    }),
                    FileType::RegularFile => {}
                    _ => return Err(StoreError::UnexpectedEntry),
                }
            }
            result.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            Ok(result)
        })
        .await
    }

    /// Lists relative regular file paths in name order.
    ///
    /// # Errors
    ///
    /// Fails for missing trees, symlinks, special files, non-UTF-8 paths, or
    /// a tree with more than `max_files` regular files.
    pub async fn list_tree(
        &self,
        path: &VolumePath,
        max_files: usize,
    ) -> Result<Vec<String>, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            let dir = volume.open_directory(Some(path.as_str()))?;
            let mut files = Vec::new();
            visit_tree(&dir, volume.0.device, &mut String::new(), &mut |path, _| {
                if files.len() == max_files {
                    return Err(StoreError::ObjectTooLarge);
                }
                files.push(path.to_owned());
                Ok(())
            })?;
            files.sort_unstable();
            Ok(files)
        })
        .await
    }

    /// Counts files and their bytes without opening each file for reading.
    ///
    /// # Errors
    ///
    /// Has the same traversal restrictions as [`Self::list_tree`].
    pub async fn tree_usage(
        &self,
        path: &VolumePath,
        max_files: usize,
    ) -> Result<TreeUsage, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().read_owned().await;
        blocking(move || {
            let _lock = lock;
            let dir = volume.open_directory(Some(path.as_str()))?;
            let mut usage = TreeUsage::default();
            visit_tree(&dir, volume.0.device, &mut String::new(), &mut |_, stat| {
                if usage.files == max_files {
                    return Err(StoreError::ObjectTooLarge);
                }
                usage.files += 1;
                usage.bytes = usage.bytes.saturating_add(stat.st_size.cast_unsigned());
                Ok(())
            })?;
            Ok(usage)
        })
        .await
    }

    /// Renames a directory to an unoccupied destination and syncs both parents.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if the destination is occupied, or
    /// an error if the source directory or its destination are unsafe or inaccessible.
    pub async fn rename_tree(&self, src: &VolumePath, dst: &VolumePath) -> Result<(), StoreError> {
        self.move_tree(src, dst, TreeMove::Rename).await
    }

    /// Publishes a prepared directory, exchanging it with an existing destination.
    ///
    /// When the destination exists, the old directory remains at `src`.
    ///
    /// # Errors
    ///
    /// Fails if either existing path is not a real directory or the move fails.
    pub async fn replace_tree(&self, src: &VolumePath, dst: &VolumePath) -> Result<(), StoreError> {
        self.move_tree(src, dst, TreeMove::Replace).await
    }

    async fn move_tree(
        &self,
        src: &VolumePath,
        dst: &VolumePath,
        op: TreeMove,
    ) -> Result<(), StoreError> {
        let volume = self.clone();
        let src = src.clone();
        let dst = dst.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let (src_parent, src_name) = src.split_parent();
            let source_parent = volume.open_directory(src_parent)?;
            let source = open_child(&source_parent, src_name, volume.0.device)?;
            let destination_parent = volume.ensure_parent(&dst)?;
            let (dst_parent, dst_name) = dst.split_parent();
            let flags = match op {
                TreeMove::Rename => RenameFlags::NOREPLACE,
                TreeMove::Replace => {
                    match open_child(&destination_parent, dst_name, volume.0.device) {
                        Ok(_) => RenameFlags::EXCHANGE,
                        Err(StoreError::NotFound) => RenameFlags::NOREPLACE,
                        Err(error) => return Err(error),
                    }
                }
            };
            fs::fsync(source)?;
            fs::renameat_with(
                &source_parent,
                src_name,
                &destination_parent,
                dst_name,
                flags,
            )?;
            fs::fsync(destination_parent)?;
            if src_parent != dst_parent {
                fs::fsync(source_parent)?;
            }
            Ok(())
        })
        .await
    }

    /// Atomically replaces `dst` with a hard link to an immutable regular file.
    ///
    /// # Errors
    ///
    /// Fails if `src` is unavailable, either path refers to an unexpected
    /// filesystem type, or the link cannot be published on the volume.
    pub async fn link_replace(&self, src: &VolumePath, dst: &VolumePath) -> Result<(), StoreError> {
        let volume = self.clone();
        let src = src.clone();
        let dst = dst.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let (source_parent, source_name) = src.split_parent();
            let source_parent = volume.open_directory(source_parent)?;
            let source = open_regular(&source_parent, source_name, volume.0.device)?;
            let parent = volume.ensure_parent(&dst)?;
            let name = dst.split_parent().1;
            let source_stat = fs::fstat(&source)?;
            match entry_stat(&parent, name, volume.0.device) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
                    return Err(StoreError::UnexpectedEntry);
                }
                Ok(stat) if source_stat.st_ino == stat.st_ino => {
                    fs::fsync(parent)?;
                    return Ok(());
                }
                Ok(_) | Err(StoreError::NotFound) => {}
                Err(error) => return Err(error),
            }
            let staged = volume.next_stage_name();
            source.sync_all()?;
            fs::linkat(
                &source_parent,
                source_name,
                &volume.0.stage,
                &staged,
                AtFlags::empty(),
            )?;
            let mut staged = StageEntry::new(volume, staged, StageKind::File);
            staged.publish(&parent, name, RenameFlags::empty())
        })
        .await
    }

    /// Removes a directory tree without following any symlinks inside it.
    ///
    /// Missing trees are treated as already removed.
    ///
    /// # Errors
    ///
    /// Fails if the root is not a real directory, the tree contains another
    /// filesystem, or a filesystem operation fails.
    pub async fn remove_tree(&self, path: &VolumePath) -> Result<(), StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let (parent, name) = path.split_parent();
            let Some(parent) = optional(volume.open_directory(parent))? else {
                return Ok(());
            };
            if let Some(dir) = optional(open_child(&parent, name, volume.0.device))? {
                clear_directory(dir, volume.0.device)?;
                fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)?;
            }
            fs::fsync(parent)?;
            Ok(())
        })
        .await
    }

    /// Removes a directory if empty, without deleting any children.
    ///
    /// Missing or nonempty directories are left alone.
    ///
    /// # Errors
    ///
    /// Fails if a component is unsafe or removal cannot be persisted.
    pub async fn remove_empty_tree(&self, path: &VolumePath) -> Result<(), StoreError> {
        let volume = self.clone();
        let path = path.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let (parent, name) = path.split_parent();
            let Some(parent) = optional(volume.open_directory(parent))? else {
                return Ok(());
            };
            check_destination(&parent, name, volume.0.device, FileType::Directory)?;
            match fs::unlinkat(&parent, name, AtFlags::REMOVEDIR) {
                Ok(()) => fs::fsync(parent)?,
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTEMPTY) => {}
                Err(error) => return Err(error.into()),
            }
            Ok(())
        })
        .await
    }

    /// Unlinks a regular file and syncs the parent directory.
    ///
    /// Missing files are treated as already removed.
    ///
    /// # Errors
    ///
    /// Fails if a component is a symlink, the file is not regular or a
    /// filesystem operation fails.
    pub async fn remove_file(&self, path: &VolumePath) -> Result<(), StoreError> {
        let locks = self.lock_path(path).await;
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = path.split_parent();
            let Some(parent) = optional(volume.open_directory(parent))? else {
                return Ok(());
            };
            check_destination(&parent, name, volume.0.device, FileType::RegularFile)?;
            optional(fs::unlinkat(&parent, name, AtFlags::empty()).map_err(StoreError::from))?;
            fs::fsync(parent)?;
            Ok(())
        })
        .await
    }
}

#[derive(Clone, Copy)]
enum TreeMove {
    Rename,
    Replace,
}

fn optional<T>(result: Result<T, StoreError>) -> Result<Option<T>, StoreError> {
    match result {
        Err(StoreError::NotFound) => Ok(None),
        result => result.map(Some),
    }
}

fn visit_tree(
    dir: &OwnedFd,
    device: Dev,
    prefix: &mut String,
    visit: &mut impl FnMut(&str, &Stat) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot_entry(name) {
            continue;
        }
        let stat = entry_stat(dir, name, device)?;
        let len = prefix.len();
        if len != 0 {
            prefix.push('/');
        }
        prefix.push_str(name.to_str().map_err(|_| StoreError::InvalidPath)?);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child = open_child(dir, name, device)?;
                visit_tree(&child, device, prefix, visit)?;
            }
            FileType::RegularFile => visit(prefix, &stat)?,
            _ => return Err(StoreError::UnexpectedEntry),
        }
        prefix.truncate(len);
    }
    Ok(())
}

pub(crate) fn stat_mtime(stat: &Stat) -> Result<SystemTime, StoreError> {
    let seconds = Duration::from_secs(stat.st_mtime.unsigned_abs());
    let fraction = Duration::from_nanos(
        u64::try_from(i128::from(stat.st_mtime_nsec)).map_err(|_| StoreError::InvalidRange)?,
    );
    let time = if stat.st_mtime < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(seconds)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(seconds)
    };
    time.and_then(|time| time.checked_add(fraction))
        .ok_or(StoreError::InvalidRange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VolumeIdentity, VolumeOptions};

    fn path(text: &str) -> VolumePath {
        text.parse().unwrap()
    }

    #[tokio::test]
    async fn exchanges_views_without_changing_open_objects() {
        let dir = tempfile::tempdir().unwrap();
        let volume = Volume::open(
            dir.path(),
            VolumeIdentity::new("repo", "test"),
            VolumeOptions::default(),
        )
        .await
        .unwrap();
        std::fs::create_dir_all(dir.path().join("active")).unwrap();
        std::fs::create_dir_all(dir.path().join("prepared")).unwrap();
        std::fs::write(dir.path().join("active/old"), b"old").unwrap();
        std::fs::write(dir.path().join("prepared/new"), b"new").unwrap();

        volume
            .replace_tree(&path("prepared"), &path("active"))
            .await
            .unwrap();
        volume
            .link_replace(&path("active/new"), &path("archive/latest"))
            .await
            .unwrap();
        volume
            .link_replace(&path("active/new"), &path("archive/latest"))
            .await
            .unwrap();
        volume.remove_tree(&path("prepared")).await.unwrap();
        volume.remove_tree(&path("active")).await.unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("archive/latest")).unwrap(),
            b"new"
        );
    }

    #[tokio::test]
    async fn enumeration_caps_entries_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let volume = Volume::open(
            dir.path(),
            VolumeIdentity::new("repo", "test"),
            VolumeOptions::default(),
        )
        .await
        .unwrap();
        std::fs::create_dir_all(dir.path().join("incoming/nested")).unwrap();
        std::fs::write(dir.path().join("incoming/nested/one"), b"abc").unwrap();
        std::fs::write(dir.path().join("incoming/two"), b"d").unwrap();
        assert!(matches!(
            volume.list_tree(&path("incoming"), 1).await,
            Err(StoreError::ObjectTooLarge)
        ));
        let usage = volume.tree_usage(&path("incoming"), 2).await.unwrap();
        assert_eq!(usage, TreeUsage { files: 2, bytes: 4 });
        std::os::unix::fs::symlink("two", dir.path().join("incoming/three")).unwrap();
        assert!(matches!(
            volume.list_tree(&path("incoming"), 3).await,
            Err(StoreError::UnexpectedEntry)
        ));
    }
}
