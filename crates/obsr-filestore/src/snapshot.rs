use std::os::fd::OwnedFd;

use rustix::fs::{self, AtFlags, Dev, Dir, FileType, RenameFlags};

use crate::{
    StoreError, Volume, VolumePath,
    volume::{
        StageEntry, StageKind, blocking, check_destination, dot_entry, entry_type, new_directory,
        open_child, open_regular,
    },
};

impl Volume {
    /// Hard-links a directory tree into a new, atomically published snapshot.
    ///
    /// Like a file commit, publication that has already started is not cancelled
    /// by dropping the future. The source and snapshot share immutable file
    /// data; application writes must always replace files rather than edit them.
    ///
    /// # Errors
    ///
    /// Fails if the destination exists, the source includes symlinks or
    /// special files, or crossing filesystems would be required.
    pub async fn snapshot_tree(
        &self,
        src: &VolumePath,
        dst: &VolumePath,
    ) -> Result<(), StoreError> {
        let volume = self.clone();
        let src = src.clone();
        let dst = dst.clone();
        let lock = self.0.tree.clone().write_owned().await;
        blocking(move || {
            let _lock = lock;
            let source = volume.open_directory(Some(src.as_str()))?;
            let device = volume.0.device;
            let name = volume.next_stage_name();
            new_directory(&volume.0.stage, &name)?;
            let mut staging = StageEntry::new(volume.clone(), name, StageKind::Directory);
            let staged_dir = open_child(&volume.0.stage, &staging.name, device)?;
            link_tree(&source, &staged_dir, device)?;
            let parent = volume.ensure_parent(&dst)?;
            staging.publish(&parent, dst.split_parent().1, RenameFlags::NOREPLACE)
        })
        .await
    }

    /// Atomically switches a symlink to an existing real directory.
    ///
    /// `target` is relative to the parent of `link`; the symlink itself is not
    /// followed by ordinary volume reads.
    ///
    /// # Errors
    ///
    /// Fails if the target cannot be safely reached, the existing destination
    /// is not a symlink, or the volume cannot finish the operation.
    pub async fn replace_symlink(
        &self,
        link: &VolumePath,
        target: &VolumePath,
    ) -> Result<(), StoreError> {
        let locks = self.lock_path(link).await;
        let volume = self.clone();
        let link = link.clone();
        let target = target.clone();
        blocking(move || {
            let _locks = locks;
            let parent = volume.open_directory(link.split_parent().0)?;
            let device = volume.0.device;
            let mut target_dir = parent.try_clone()?;
            for name in target.as_str().split('/') {
                target_dir = open_child(&target_dir, name, device)?;
            }
            let name = link.split_parent().1;
            check_destination(&parent, name, device, FileType::Symlink)?;
            let tmp = volume.next_stage_name();
            fs::symlinkat(target.as_str(), &volume.0.stage, &tmp)?;
            let mut staged = StageEntry::new(volume, tmp, StageKind::File);
            staged.publish(&parent, name, RenameFlags::empty())
        })
        .await
    }
}

fn link_tree(source: &OwnedFd, destination: &OwnedFd, device: Dev) -> Result<(), StoreError> {
    for entry in Dir::read_from(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot_entry(name) {
            continue;
        }
        match entry_type(source, name, device)? {
            FileType::Directory => {
                let child = open_child(source, name, device)?;
                new_directory(destination, name)?;
                let snapshot_child = open_child(destination, name, device)?;
                link_tree(&child, &snapshot_child, device)?;
            }
            FileType::RegularFile => {
                let file = open_regular(source, name, device)?;
                fs::linkat(source, name, destination, name, AtFlags::empty())?;
                file.sync_all()?;
            }
            _ => return Err(StoreError::UnexpectedEntry),
        }
    }
    fs::fsync(destination)?;
    Ok(())
}
