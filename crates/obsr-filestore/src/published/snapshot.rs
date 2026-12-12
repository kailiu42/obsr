use std::{
    io::{self, Read as _, Write as _},
    os::fd::OwnedFd,
    path::PathBuf,
    sync::Arc,
};

use obsr_model::types::{Arch, Attempt, JobId, MultibuildName};
use rustix::fs::{self, AtFlags, Dev, Dir, FileType, RenameFlags};

use crate::{
    StoreError, VolumePath,
    layout::RepoLayout,
    path::valid_component,
    volume::{
        dot_entry, entry_stat, entry_type, new_directory, new_file, open_child, open_regular, walk,
    },
};

use super::{MANIFEST, PrpDir, PublishArea, SnapshotName, TREE, ensure_directory};

/// A pinned, read-only package directory from the current build view.
#[derive(Debug)]
pub struct BuildReader {
    dir: OwnedFd,
    device: Dev,
}

impl PublishArea {
    /// Pins a package directory without following symlinks or crossing a filesystem.
    ///
    /// # Errors
    ///
    /// Fails if the builds are missing, a component is unsafe, or the ID is nonpositive.
    pub fn build_package(
        &self,
        repository_id: i64,
        arch: &Arch,
        package: &MultibuildName,
    ) -> Result<BuildReader, StoreError> {
        if repository_id <= 0 {
            return Err(StoreError::InvalidPath);
        }
        let path = RepoLayout::package(repository_id, arch, package)?;
        let device = self.0.device;
        let dir = walk(&self.0.root, Some(path.as_str()), |parent, component| {
            open_child(parent, component, device)
        })?;
        Ok(BuildReader { dir, device })
    }
}

impl BuildReader {
    /// Checks the immutable attempt marker in the pinned build directory.
    ///
    /// The caller must check the marker before linking any of that package view's RPMs.
    ///
    /// # Errors
    ///
    /// Fails if the marker is missing, is not a regular file, or cannot be read.
    pub fn matches_job(&self, job: JobId, attempt: Attempt) -> Result<bool, StoreError> {
        let expected = format!("{job}/{attempt}");
        // A signed i64, slash and unsigned u32 use no more than 31 ASCII bytes.
        let mut actual = [0; 31];
        let actual = &mut actual[..expected.len()];
        let mut file = open_regular(&self.dir, ".job", self.device)?;
        match file.read_exact(actual) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        Ok(actual == expected.as_bytes() && file.read(&mut [0])? == 0)
    }
}

/// An exclusively created snapshot that is not visible to download readers.
#[derive(Debug)]
pub struct StagedSnapshot {
    repo: PrpDir,
    name: SnapshotName,
    staged: String,
    dir: OwnedFd,
    tree: OwnedFd,
}

/// A read-only handle to a sealed snapshot's files and manifest.
#[derive(Debug)]
pub struct SealedSnapshot {
    repo: PrpDir,
    name: SnapshotName,
    dir: OwnedFd,
    tree: OwnedFd,
}

impl PrpDir {
    /// Exclusively creates `.<generation>-<nonce>.tmp/` and its served tree.
    ///
    /// Abandoned directories, including interrupted stages, are left to publisher GC.
    ///
    /// # Blocking
    ///
    /// Acquires the publisher lock internally, blocking the calling thread while
    /// another holder owns the lock.
    ///
    /// # Deadlocks
    ///
    /// Do not call this method while holding a [`PrpLock`](crate::PrpLock) for the same
    /// repository. Drop the guard returned by [`PrpDir::lock`] before calling `stage`.
    ///
    /// # Errors
    ///
    /// Fails if the publisher lock cannot be acquired, the name is already staged,
    /// or the filesystem cannot create the tree.
    pub fn stage(&self, name: &SnapshotName) -> Result<StagedSnapshot, StoreError> {
        let _lock = self.lock_sync()?;
        let parent = &self.0.dir;
        let device = self.device();
        let staged = name.staged_name();
        new_directory(parent, staged.as_str())?;
        let dir = open_child(parent, staged.as_str(), device)?;
        new_directory(&dir, TREE)?;
        let tree = open_child(&dir, TREE, device)?;
        Ok(StagedSnapshot {
            repo: self.clone(),
            name: name.clone(),
            staged,
            dir,
            tree,
        })
    }

    /// Opens a previously sealed snapshot without following any path symlinks.
    ///
    /// # Errors
    ///
    /// Fails if the snapshot or served tree is missing or unsafe.
    pub fn snapshot(&self, name: &SnapshotName) -> Result<SealedSnapshot, StoreError> {
        let device = self.device();
        let dir = open_child(&self.0.dir, name.as_str(), device)?;
        let tree = open_child(&dir, TREE, device)?;
        Ok(SealedSnapshot {
            repo: self.clone(),
            name: name.clone(),
            dir,
            tree,
        })
    }
}

impl StagedSnapshot {
    /// Returns the private tree path for the metadata generator.
    pub fn tree_path(&self) -> PathBuf {
        self.repo.path().join(&self.staged).join(TREE)
    }

    /// Writes the snapshot manifest outside the tree served to downloads.
    ///
    /// # Errors
    ///
    /// Fails if a manifest already exists or could not be written.
    pub fn write_manifest(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let mut file = new_file(&self.dir, MANIFEST)?;
        file.write_all(bytes)?;
        Ok(())
    }

    /// Links an RPM from a package directory after its job marker has been checked.
    ///
    /// # Errors
    ///
    /// Fails for a non-RPM basename, missing or unsafe entries, a size mismatch,
    /// an existing destination, or a filesystem error.
    pub fn link_build(
        &self,
        source: &BuildReader,
        name: &str,
        destination: &VolumePath,
        size: u64,
    ) -> Result<(), StoreError> {
        if !valid_component(name) || !name.ends_with(".rpm") {
            return Err(StoreError::InvalidPath);
        }
        if source.device != self.repo.device() {
            return Err(StoreError::CrossDevice);
        }
        self.link(&source.dir, name, destination, size)
    }

    /// Carries over a file from an earlier sealed snapshot of this repository.
    ///
    /// # Errors
    ///
    /// Fails for an unrelated snapshot, missing or unsafe files, a size
    /// mismatch, an existing destination, or a filesystem error.
    pub fn link_snapshot(
        &self,
        source: &SealedSnapshot,
        source_path: &VolumePath,
        destination: &VolumePath,
        size: u64,
    ) -> Result<(), StoreError> {
        let device = self.repo.device();
        if source.repo.device() != device {
            return Err(StoreError::CrossDevice);
        }
        if !Arc::ptr_eq(&self.repo.0, &source.repo.0)
            && fs::fstat(&self.repo.0.dir)?.st_ino != fs::fstat(&source.repo.0.dir)?.st_ino
        {
            return Err(StoreError::InvalidPath);
        }
        let (parent, name) = source_path.split_parent();
        if parent.is_some() {
            let dir = walk(&source.tree, parent, |parent, component| {
                open_child(parent, component, device)
            })?;
            self.link(&dir, name, destination, size)
        } else {
            self.link(&source.tree, name, destination, size)
        }
    }

    fn link(
        &self,
        source: &OwnedFd,
        name: &str,
        destination: &VolumePath,
        size: u64,
    ) -> Result<(), StoreError> {
        let device = self.repo.device();
        let origin = entry_stat(source, name, device)?;
        if FileType::from_raw_mode(origin.st_mode) != FileType::RegularFile
            || u64::try_from(origin.st_size) != Ok(size)
        {
            return Err(StoreError::UnexpectedEntry);
        }
        let (parent, dest_name) = destination.split_parent();
        let dir = parent
            .map(|parent| {
                walk(&self.tree, Some(parent), |dir, component| {
                    ensure_directory(dir, component, device)
                })
            })
            .transpose()?;
        let dest = dir.as_ref().unwrap_or(&self.tree);
        fs::linkat(source, name, dest, dest_name, AtFlags::empty())?;
        let linked = entry_stat(dest, dest_name, device)?;
        if linked.st_ino != origin.st_ino || u64::try_from(linked.st_size) != Ok(size) {
            fs::unlinkat(dest, dest_name, AtFlags::empty())?;
            return Err(StoreError::UnexpectedEntry);
        }
        Ok(())
    }

    /// Syncs the staged contents bottom-up, then atomically seals the snapshot.
    ///
    /// # Blocking
    ///
    /// Acquires the publisher lock internally after syncing the staged contents,
    /// blocking the calling thread while another holder owns the lock.
    ///
    /// # Deadlocks
    ///
    /// Do not call this method while holding a [`PrpLock`](crate::PrpLock) for the same
    /// repository. Drop the guard returned by [`PrpDir::lock`] before calling `seal`.
    ///
    /// # Errors
    ///
    /// Fails if the publisher lock cannot be acquired, the staging directory has
    /// been reclaimed, the sealed name is occupied, or an entry cannot be safely
    /// accessed or synced.
    pub fn seal(self) -> Result<SealedSnapshot, StoreError> {
        let device = self.repo.device();
        open_regular(&self.dir, MANIFEST, device)?;
        sync_tree(&self.dir, device)?;
        let _lock = self.repo.lock_sync()?;
        let parent = &self.repo.0.dir;
        let entry = entry_stat(parent, self.staged.as_str(), device)?;
        if entry.st_ino != fs::fstat(&self.dir)?.st_ino {
            return Err(StoreError::NotFound);
        }
        fs::renameat_with(
            parent,
            self.staged.as_str(),
            parent,
            self.name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        fs::fsync(parent)?;
        // Another process may have created the parents but not yet synced them.
        fs::fsync(&self.repo.0.published)?;
        fs::fsync(&self.repo.0.area.0.root)?;
        Ok(SealedSnapshot {
            repo: self.repo,
            name: self.name,
            dir: self.dir,
            tree: self.tree,
        })
    }
}

impl SealedSnapshot {
    /// Returns the sealed tree path for read-only metadata reuse.
    pub fn tree_path(&self) -> PathBuf {
        self.repo.path().join(self.name.as_str()).join(TREE)
    }

    /// Reads the manifest belonging to this snapshot, not the mutable `current` link.
    ///
    /// # Errors
    ///
    /// Fails if the manifest is missing, unsafe, or cannot be read.
    pub fn read_manifest(&self) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::new();
        open_regular(&self.dir, MANIFEST, self.repo.device())?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

fn sync_tree(dir: &OwnedFd, device: Dev) -> Result<(), StoreError> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot_entry(name) {
            continue;
        }
        match entry_type(dir, name, device)? {
            FileType::Directory => sync_tree(&open_child(dir, name, device)?, device)?,
            FileType::RegularFile => open_regular(dir, name, device)?.sync_all()?,
            _ => return Err(StoreError::UnexpectedEntry),
        }
    }
    fs::fsync(dir)?;
    Ok(())
}
