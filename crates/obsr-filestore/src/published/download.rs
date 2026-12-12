use std::os::fd::OwnedFd;

use rustix::fs::{Dev, Dir, FileType};

use crate::{
    ObjectReader, StoreError, Volume, VolumePath,
    path::PUBLISHED,
    volume::{blocking, dot_entry, entry_stat, open_child, open_regular, walk},
};

use super::{SnapshotName, TREE, current, read_link, repository_name};

/// A directory listing or a pinned file from a sealed publication.
#[derive(Debug)]
pub enum PublishedEntry {
    /// Direct children ordered by basename.
    Directory(Vec<PublishedListEntry>),
    /// A file opened without following links.
    File(ObjectReader),
}

/// A direct child of a published download directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedListEntry {
    /// UTF-8 basename relative to the listed directory.
    pub name: String,
    /// Whether the child is a directory.
    pub directory: bool,
    /// File size in bytes, or zero for a directory.
    pub size: u64,
}

impl Volume {
    /// Reads a confined symlink's target without following it.
    ///
    /// # Errors
    ///
    /// Fails if the path is missing, has an unsafe parent, or is not a UTF-8 symlink.
    pub async fn read_symlink(&self, path: &VolumePath) -> Result<String, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            read_link(&parent, name, volume.0.device)
        })
        .await
    }

    /// Opens a file or lists a directory within the current published tree.
    ///
    /// Directory listings are checked against `current` after enumeration.
    /// A missing entry or a changed pointer triggers one retry. Open files
    /// remain readable even if their snapshot is collected.
    /// Neither the snapshot manifest nor an unsealed snapshot is addressable.
    ///
    /// # Errors
    ///
    /// Fails when there is no current snapshot, the entry is missing, the current
    /// pointer is malformed, or an entry cannot be accessed safely.
    pub async fn open_published(
        &self,
        repository_id: i64,
        path: Option<&VolumePath>,
    ) -> Result<PublishedEntry, StoreError> {
        let repo = repository_name(repository_id)?;
        let volume = self.clone();
        let path = path.cloned();
        blocking(move || {
            let device = volume.0.device;
            let published = open_child(&volume.0.root, PUBLISHED, device)?;
            let repo = open_child(&published, repo.as_str(), device)?;
            let lookup = || lookup_published(&repo, path.as_ref(), device);
            match lookup() {
                Err(StoreError::NotFound) => lookup(),
                other => other,
            }
        })
        .await
    }
}

fn lookup_published(
    repo: &OwnedFd,
    path: Option<&VolumePath>,
    device: Dev,
) -> Result<PublishedEntry, StoreError> {
    let (snapshot, target) = resolve(repo, path, device)?;
    match target {
        Target::File(file) => Ok(PublishedEntry::File(file)),
        Target::Directory(dir) => {
            let children = list_directory(&dir, device)?;
            // An open directory pins the inode, not the entries being reaped.
            confirm_current(repo, &snapshot, device)?;
            Ok(PublishedEntry::Directory(children))
        }
    }
}

pub(super) enum Target {
    File(ObjectReader),
    Directory(OwnedFd),
}

pub(super) fn resolve(
    repo: &OwnedFd,
    path: Option<&VolumePath>,
    device: Dev,
) -> Result<(SnapshotName, Target), StoreError> {
    let snapshot = current(repo, device)?.ok_or(StoreError::NotFound)?;
    let root = open_child(repo, snapshot.as_str(), device)?;
    let mut dir = open_child(&root, TREE, device)?;
    if let Some(path) = path {
        let (parent, name) = path.split_parent();
        if parent.is_some() {
            dir = walk(&dir, parent, |dir, component| {
                open_child(dir, component, device)
            })?;
        }
        let stat = entry_stat(&dir, name, device)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                let file = ObjectReader::new(open_regular(&dir, name, device)?)?;
                return Ok((snapshot, Target::File(file)));
            }
            FileType::Directory => dir = open_child(&dir, name, device)?,
            _ => return Err(StoreError::UnexpectedEntry),
        }
    }
    Ok((snapshot, Target::Directory(dir)))
}

pub(super) fn list_directory(
    dir: &OwnedFd,
    device: Dev,
) -> Result<Vec<PublishedListEntry>, StoreError> {
    let mut children = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot_entry(name) {
            continue;
        }
        let stat = entry_stat(dir, name, device)?;
        let (directory, size) = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => (
                false,
                u64::try_from(stat.st_size).map_err(|_| StoreError::UnexpectedEntry)?,
            ),
            FileType::Directory => (true, 0),
            _ => continue,
        };
        children.push(PublishedListEntry {
            name: name.to_str().map_err(|_| StoreError::InvalidPath)?.into(),
            directory,
            size,
        });
    }
    children.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(children)
}

pub(super) fn confirm_current(
    repo: &OwnedFd,
    snapshot: &SnapshotName,
    device: Dev,
) -> Result<(), StoreError> {
    if current(repo, device)?.as_ref() == Some(snapshot) {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}
