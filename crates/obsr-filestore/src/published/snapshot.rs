use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::OwnedFd,
    path::PathBuf,
    sync::Arc,
};

use obsr_model::types::{Arch, Attempt, JobId, MultibuildName};
use rustix::fs::{self, AtFlags, Dev, Dir, FileType, Mode, OFlags, RenameFlags};

use crate::{
    StoreError,
    layout::{PACKAGE_SUCCESS_JOB, PACKAGE_SUCCESS_TRANSFER, RepoLayout, SCC_PROMOTION_DIRECTORY},
    path::valid_component,
    volume::{
        FILE_FLAGS, check_device, dot_entry, entry_stat, entry_type, new_directory, new_file,
        open_child, open_regular, walk,
    },
};

use super::{
    MANIFEST, PrpDir, PublishArea, PublishedFormat, PublishedKind, PublishedPath, SnapshotName,
    TREE, ensure_directory,
    path::{debian_build_binary_parts, yocto_build_location},
};

/// A pinned, read-only package directory from the current build view.
#[derive(Debug)]
pub struct BuildReader {
    area: PublishArea,
    dir: OwnedFd,
}

type TransferMarkers = Vec<(MultibuildName, Vec<u8>)>;

impl PublishArea {
    fn package_projection_pending(
        &self,
        repository_id: i64,
        arch: &Arch,
    ) -> Result<bool, StoreError> {
        let path = RepoLayout::tmp(repository_id, arch)?;
        let device = self.0.device;
        let dir = match walk(&self.0.root, Some(path.as_str()), |parent, component| {
            open_child(parent, component, device)
        }) {
            Ok(dir) => dir,
            Err(StoreError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name.starts_with(b"transfer-") || name == SCC_PROMOTION_DIRECTORY.as_bytes() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Finds transfer-marked producer directories on the requested repository architecture.
    ///
    /// Returns `None` if an armed journal may still be installing a view. Capture the
    /// database snapshot before discovering markers, then independently verify each result.
    ///
    /// # Errors
    ///
    /// Fails on unreadable or unsafe paths or markers.
    pub fn transferred_packages(
        &self,
        repository_id: i64,
        arch: &Arch,
    ) -> Result<Option<TransferMarkers>, StoreError> {
        if repository_id <= 0 {
            return Err(StoreError::InvalidPath);
        }
        // A transfer or promotion visible to the caller armed its journal before
        // committing. If it is gone, the view was installed before this scan.
        if self.package_projection_pending(repository_id, arch)? {
            return Ok(None);
        }
        let path = RepoLayout::build_arch(repository_id, arch)?;
        let device = self.0.device;
        let dir = match walk(&self.0.root, Some(path.as_str()), |parent, component| {
            open_child(parent, component, device)
        }) {
            Ok(dir) => dir,
            Err(StoreError::NotFound) => return Ok(Some(Vec::new())),
            Err(error) => return Err(error),
        };
        let mut packages = Vec::new();
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(producer) = name
                .to_str()
                .ok()
                .filter(|name| !name.starts_with('.'))
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };
            let producer_dir = match entry_type(&dir, name, device) {
                Ok(FileType::Directory) => match open_child(&dir, name, device) {
                    Ok(dir) => dir,
                    Err(StoreError::NotFound) => continue,
                    Err(error) => return Err(error),
                },
                Ok(_) | Err(StoreError::NotFound) => continue,
                Err(error) => return Err(error),
            };
            if let Some(marker) = transfer_marker(&producer_dir, device)? {
                packages.push((producer, marker));
            }
        }
        Ok(Some(packages))
    }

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
        Ok(BuildReader {
            area: self.clone(),
            dir,
        })
    }
}

impl BuildReader {
    /// Checks which attempt produced the artifacts in the pinned build directory.
    ///
    /// Failed and unchanged imports preserve the successful artifact producer.
    /// Only legacy views without that marker fall back to the last import marker.
    /// A transfer view never matches a build job.
    /// The caller must check the producer before linking artifacts.
    ///
    /// # Errors
    ///
    /// Fails if the marker is missing, is not a regular file, or cannot be read.
    pub fn matches_job(&self, job: JobId, attempt: Attempt) -> Result<bool, StoreError> {
        let device = self.area.0.device;
        match entry_stat(&self.dir, PACKAGE_SUCCESS_TRANSFER, device) {
            Ok(_) => return Ok(false),
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let mut file = match open_regular(&self.dir, PACKAGE_SUCCESS_JOB, device) {
            Err(StoreError::NotFound) => open_regular(&self.dir, ".job", device)?,
            result => result?,
        };
        Ok(job_prefix_matches(&mut file, job, attempt)? && file.read(&mut [0])? == 0)
    }

    /// Checks the Yocto import marker, whose final field is the winning lease ID.
    ///
    /// # Errors
    ///
    /// Fails if the marker is missing, is not a regular file, or cannot be read.
    pub fn matches_yocto_job(&self, job: JobId, attempt: Attempt) -> Result<bool, StoreError> {
        let mut file = open_regular(&self.dir, ".job", self.area.0.device)?;
        if !job_prefix_matches(&mut file, job, attempt)? {
            return Ok(false);
        }
        // Slash, positive i64, and one extra byte to detect an oversized marker.
        let mut tail = [0; 21];
        let mut remaining = tail.as_mut_slice();
        io::copy(&mut file.take(21), &mut remaining)?;
        let len = 21 - remaining.len();
        let Some(lease) = tail[..len].strip_prefix(b"/") else {
            return Ok(false);
        };
        Ok(lease.len() <= 19
            && lease.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(lease)
                .is_ok_and(|lease| lease.parse::<i64>().is_ok_and(|lease| lease > 0)))
    }

    /// Reads the transfer identity marker from this pinned directory, if present.
    ///
    /// # Errors
    ///
    /// Fails if the marker is not a regular file, cannot be read, or exceeds 128 bytes.
    pub fn transfer_marker(&self) -> Result<Option<Vec<u8>>, StoreError> {
        transfer_marker(&self.dir, self.area.0.device)
    }

    /// Opens an artifact in the pinned build directory before linking it.
    ///
    /// The caller must verify the job or transfer marker before opening artifacts.
    ///
    /// # Errors
    ///
    /// Fails if the path lacks a build location, or if the build entry is missing,
    /// is not a regular file, or crosses a filesystem.
    pub fn open_artifact(&self, path: &PublishedPath) -> Result<File, StoreError> {
        self.open_build_location(path.build_location()?)
    }

    /// Opens a Yocto deployment file by its original build-relative path.
    ///
    /// The caller must verify the Yocto job marker before opening artifacts.
    ///
    /// # Errors
    ///
    /// Fails if the path is invalid, missing, is not a regular file, or crosses
    /// a filesystem.
    pub fn open_yocto_artifact(&self, relative: &str) -> Result<File, StoreError> {
        self.open_build_location(yocto_build_location(relative)?)
    }

    fn open_build_location(
        &self,
        (parent, name): (Option<&str>, &str),
    ) -> Result<File, StoreError> {
        let device = self.area.0.device;
        let dir = open_artifact_parent(&self.dir, parent, device)?;
        open_regular(dir.as_ref().unwrap_or(&self.dir), name, device)
    }

    /// Opens a Debian binary by its build basename before its canonical destination is known.
    ///
    /// The caller must verify the job or transfer marker before opening artifacts.
    ///
    /// # Errors
    ///
    /// Fails if the name is not a safe `.deb` or `.ddeb` basename, or if the entry
    /// is missing, is not a regular file, or crosses a filesystem.
    pub fn open_debian_binary(&self, filename: &str) -> Result<File, StoreError> {
        debian_build_binary_parts(filename).ok_or(StoreError::InvalidPath)?;
        open_regular(&self.dir, filename, self.area.0.device)
    }
}

fn open_artifact_parent(
    root: &OwnedFd,
    parent: Option<&str>,
    device: Dev,
) -> Result<Option<OwnedFd>, StoreError> {
    parent
        .map(|parent| {
            walk(root, Some(parent), |dir, component| {
                open_child(dir, component, device)
            })
        })
        .transpose()
}

fn job_prefix_matches(file: &mut File, job: JobId, attempt: Attempt) -> Result<bool, StoreError> {
    // A signed i64, slash and unsigned u32 use no more than 31 ASCII bytes.
    let mut expected = [0; 31];
    let mut remaining = expected.as_mut_slice();
    write!(remaining, "{job}/{attempt}")?;
    let len = 31 - remaining.len();
    let mut actual = [0; 31];
    match file.read_exact(&mut actual[..len]) {
        Ok(()) => Ok(actual[..len] == expected[..len]),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn transfer_marker(dir: &OwnedFd, device: Dev) -> Result<Option<Vec<u8>>, StoreError> {
    const MAX_MARKER_LEN: u64 = 128;
    let file = match open_regular(dir, PACKAGE_SUCCESS_TRANSFER, device) {
        Ok(file) => file,
        Err(StoreError::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut marker = Vec::new();
    file.take(MAX_MARKER_LEN + 1).read_to_end(&mut marker)?;
    if marker.len() as u64 > MAX_MARKER_LEN {
        return Err(StoreError::ObjectTooLarge);
    }
    Ok(Some(marker))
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

    /// Links an artifact from a package directory after its producer has been checked.
    ///
    /// Returns the pinned regular file linked into the tree so callers can verify it.
    ///
    /// # Errors
    ///
    /// Fails when the path does not identify a build source, for a different volume,
    /// missing or unsafe entries, a size mismatch, an existing destination, or a
    /// filesystem error.
    pub fn link_build(
        &self,
        source: &BuildReader,
        path: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        self.link_build_location(source, path.build_location()?, path, size)
    }

    /// Links a checked Yocto build artifact into its native feed without renaming it.
    ///
    /// The caller must verify the Yocto job marker and verify the hash of the
    /// returned pinned file.
    ///
    /// # Errors
    ///
    /// Fails when the source path is invalid, the destination is not a Yocto feed
    /// package with the matching basename, the size differs, or the link cannot
    /// safely be created.
    pub fn link_yocto_feed(
        &self,
        source: &BuildReader,
        relative: &str,
        path: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        let location = yocto_build_location(relative)?;
        if path.format() != PublishedFormat::Yocto
            || path.kind() != PublishedKind::Package
            || path.filename() != location.1
        {
            return Err(StoreError::InvalidPath);
        }
        self.link_build_location(source, location, path, size)
    }

    fn link_build_location(
        &self,
        source: &BuildReader,
        location: (Option<&str>, &str),
        path: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        let target = &self.repo.0.area;
        if source.area.0.device != target.0.device
            || (!Arc::ptr_eq(&source.area.0, &target.0)
                && fs::fstat(&source.area.0.root)?.st_ino != fs::fstat(&target.0.root)?.st_ino)
        {
            return Err(StoreError::CrossDevice);
        }
        self.link(&source.dir, location, path, size)
    }

    /// Carries over an artifact at the same typed path from an earlier snapshot.
    ///
    /// Returns the pinned regular file linked into the tree so callers can verify it.
    ///
    /// # Errors
    ///
    /// Fails for an unrelated snapshot, missing or unsafe files, a size
    /// mismatch, an existing destination, or a filesystem error.
    pub fn link_snapshot(
        &self,
        source: &SealedSnapshot,
        path: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        self.link_snapshot_at(source, path, path, size)
    }

    /// Carries over a sealed artifact at a different validated destination.
    ///
    /// # Errors
    ///
    /// Fails for a format mismatch or when the snapshot file cannot safely be linked.
    pub fn link_snapshot_at(
        &self,
        source: &SealedSnapshot,
        from: &PublishedPath,
        to: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        if from.format() != to.format() {
            return Err(StoreError::InvalidPath);
        }
        let device = self.repo.device();
        if source.repo.device() != device {
            return Err(StoreError::CrossDevice);
        }
        if !Arc::ptr_eq(&self.repo.0, &source.repo.0)
            && fs::fstat(&self.repo.0.dir)?.st_ino != fs::fstat(&source.repo.0.dir)?.st_ino
        {
            return Err(StoreError::InvalidPath);
        }
        self.link(
            &source.tree,
            (Some(from.directory()), from.filename()),
            to,
            size,
        )
    }

    fn link(
        &self,
        source_root: &OwnedFd,
        (parent, source_name): (Option<&str>, &str),
        path: &PublishedPath,
        size: u64,
    ) -> Result<File, StoreError> {
        let device = self.repo.device();
        let source = open_artifact_parent(source_root, parent, device)?;
        let source = source.as_ref().unwrap_or(source_root);
        let file = fs::openat(
            source,
            source_name,
            OFlags::RDONLY | FILE_FLAGS,
            Mode::empty(),
        )?;
        let origin = fs::fstat(&file)?;
        check_device(&origin, device)?;
        if FileType::from_raw_mode(origin.st_mode) != FileType::RegularFile
            || u64::try_from(origin.st_size) != Ok(size)
        {
            return Err(StoreError::UnexpectedEntry);
        }
        let dest = walk(&self.tree, Some(path.directory()), |dir, component| {
            ensure_directory(dir, component, device)
        })?;
        let dest_name = path.filename();
        fs::linkat(source, source_name, &dest, dest_name, AtFlags::empty())?;
        let linked = entry_stat(&dest, dest_name, device)?;
        // The source name may have changed after open; only retain the pinned inode.
        if linked.st_ino != origin.st_ino || u64::try_from(linked.st_size) != Ok(size) {
            fs::unlinkat(&dest, dest_name, AtFlags::empty())?;
            return Err(StoreError::UnexpectedEntry);
        }
        Ok(File::from(file))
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

    /// Opens the artifact at its canonical path in the pinned sealed tree.
    ///
    /// # Errors
    ///
    /// Fails if a component is missing or unsafe, or the artifact is not a regular file.
    pub fn open_artifact(&self, path: &PublishedPath) -> Result<File, StoreError> {
        let device = self.repo.device();
        let dir = walk(&self.tree, Some(path.directory()), |dir, component| {
            open_child(dir, component, device)
        })?;
        open_regular(dir, path.filename(), device)
    }

    /// Opens a named repository metadata file at the root of the pinned sealed tree.
    ///
    /// # Errors
    ///
    /// Fails for unsafe basenames, missing or nonregular entries, or filesystem boundaries.
    pub fn open_root_file(&self, filename: &str) -> Result<File, StoreError> {
        if !valid_component(filename) {
            return Err(StoreError::InvalidPath);
        }
        open_regular(&self.tree, filename, self.repo.device())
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
