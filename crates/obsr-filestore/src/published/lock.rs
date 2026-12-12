use std::{
    fs::File,
    io::{Read as _, Write as _},
    os::fd::OwnedFd,
};

use rustix::fs::{self, AtFlags, Dev, Dir, FileType, OFlags, RenameFlags};

use crate::{
    StoreError,
    path::LOCK,
    volume::{
        FILE_FLAGS, FILE_MODE, blocking, check_destination, check_regular, clear_directory,
        dot_entry, entry_stat, entry_type, new_file, open_child, open_regular,
    },
};

use super::{CURRENT, PrpDir, SnapshotName, current, ensure_directory, nonce, optional, read_link};

const GC: &str = ".gc.json";
const GC_TMP: &str = ".gc.tmp";
const CURRENT_TMP: &str = ".current.tmp";
const TRASH: &str = ".trash";
const RETIRED_PREFIX: &str = ".retired-";

/// A staged or sealed snapshot directory belonging to one repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotEntry {
    /// The name shared by the sealed directory and its staging precursor.
    pub name: SnapshotName,
    /// Whether this entry is the staging precursor rather than the sealed directory.
    pub staged: bool,
}

impl SnapshotEntry {
    /// Returns the exact on-disk basename, including the staging decoration if present.
    pub fn directory_name(&self) -> String {
        if self.staged {
            self.name.staged_name()
        } else {
            self.name.as_str().into()
        }
    }

    fn from_directory(name: &str) -> Option<Self> {
        if let Some(staged) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".tmp")) {
            return Some(Self {
                name: staged.parse().ok()?,
                staged: true,
            });
        }
        Some(Self {
            name: name.parse().ok()?,
            staged: false,
        })
    }
}

/// Holds one repository's exclusive filesystem lock until dropped.
///
/// The lock is not reentrant. Drop the guard before calling [`PrpDir::stage`]
/// or [`super::StagedSnapshot::seal`] for the same repository: both acquire it
/// internally, so calling either while holding the guard can deadlock.
#[derive(Debug)]
pub struct PrpLock {
    repo: PrpDir,
    _lock: File,
}

impl PrpDir {
    /// Acquires the lock shared by the repository's publisher processes.
    ///
    /// The lock is not reentrant. Do not acquire it again, call [`Self::stage`],
    /// or call [`super::StagedSnapshot::seal`] for the same repository while
    /// holding the returned guard.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] for a retired directory, or another
    /// error if the lock cannot be safely opened or acquired.
    pub async fn lock(&self) -> Result<PrpLock, StoreError> {
        let repo = self.clone();
        blocking(move || repo.lock_sync()).await
    }

    pub(super) fn lock_sync(&self) -> Result<PrpLock, StoreError> {
        let dir = &self.0.dir;
        let lock = fs::openat(
            dir,
            LOCK,
            OFlags::RDWR | OFlags::CREATE | FILE_FLAGS,
            FILE_MODE,
        )?;
        check_regular(&lock, self.device())?;
        let lock = File::from(lock);
        lock.lock()?;
        // Retirement moves the directory, with its lock, out of the ID
        // namespace. Waiters on its old inode must not act on a detached
        // repository or on a new directory now occupying the same name.
        let named = entry_stat(&self.0.published, self.0.name.as_str(), self.device())?;
        if named.st_ino != fs::fstat(dir)?.st_ino {
            return Err(StoreError::NotFound);
        }
        Ok(PrpLock {
            repo: self.clone(),
            _lock: lock,
        })
    }
}

impl PrpLock {
    /// Reads the validated relative target of the current publication link.
    ///
    /// # Errors
    ///
    /// Fails if the pointer is neither missing nor a valid snapshot symlink.
    pub fn current(&self) -> Result<Option<SnapshotName>, StoreError> {
        current(&self.repo.0.dir, self.repo.device())
    }

    /// Atomically sets or clears the current publication link and syncs the directory.
    ///
    /// The caller must obtain the authoritative pointer while holding this lock.
    ///
    /// # Errors
    ///
    /// Fails if the target cannot be opened as a sealed tree, `current` exists as
    /// something other than a symlink, or a filesystem operation fails.
    pub fn set_current(&self, target: Option<&SnapshotName>) -> Result<(), StoreError> {
        let dir = &self.repo.0.dir;
        let device = self.repo.device();
        if let Some(target) = target {
            self.repo.snapshot(target)?;
            match read_link(dir, CURRENT, device) {
                Ok(old) if old == target.as_str() => {
                    fs::fsync(dir)?;
                    return Ok(());
                }
                Ok(_) | Err(StoreError::InvalidPath | StoreError::NotFound) => {}
                Err(error) => return Err(error),
            }
            unlink_checked(dir, CURRENT_TMP, FileType::Symlink, device)?;
            fs::symlinkat(target.as_str(), dir, CURRENT_TMP)?;
            fs::renameat(dir, CURRENT_TMP, dir, CURRENT)?;
        } else {
            unlink_checked(dir, CURRENT, FileType::Symlink, device)?;
        }
        fs::fsync(dir)?;
        Ok(())
    }

    /// Enumerates staged and sealed snapshots, ordered by generation and basename.
    ///
    /// Unknown names are ignored and are never garbage-collected as snapshots.
    ///
    /// # Errors
    ///
    /// Fails if a recognized entry is not a real directory or cannot be inspected.
    pub fn snapshots(&self) -> Result<Vec<SnapshotEntry>, StoreError> {
        let dir = &self.repo.0.dir;
        let mut snapshots = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(snapshot) = name.to_str().ok().and_then(SnapshotEntry::from_directory) {
                if entry_type(dir, name, self.repo.device())? != FileType::Directory {
                    return Err(StoreError::UnexpectedEntry);
                }
                snapshots.push(snapshot);
            }
        }
        snapshots.sort_unstable_by(|a, b| (&a.name, a.staged).cmp(&(&b.name, b.staged)));
        Ok(snapshots)
    }

    /// Reads the publisher's GC journal if it exists.
    ///
    /// # Errors
    ///
    /// Fails if the journal cannot be safely opened or read.
    pub fn read_gc(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(mut gc) = optional(open_regular(&self.repo.0.dir, GC, self.repo.device()))? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        gc.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// Replaces the journal with complete data and syncs its directory.
    ///
    /// # Errors
    ///
    /// Fails if the journal path is unsafe or writing, renaming or syncing fails.
    pub fn write_gc(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = &self.repo.0.dir;
        let device = self.repo.device();
        check_destination(dir, GC, device, FileType::RegularFile)?;
        unlink_checked(dir, GC_TMP, FileType::RegularFile, device)?;
        let mut gc = new_file(dir, GC_TMP)?;
        gc.write_all(bytes)?;
        gc.sync_all()?;
        fs::renameat(dir, GC_TMP, dir, GC)?;
        fs::fsync(dir)?;
        Ok(())
    }

    /// Durably moves a snapshot out of the published namespace and into `.trash/`.
    ///
    /// The caller must check the age and all references while holding this lock.
    ///
    /// # Errors
    ///
    /// Fails if the snapshot is missing or unsafe, or the move cannot be persisted.
    pub fn trash(&self, entry: &SnapshotEntry) -> Result<(), StoreError> {
        let dir = &self.repo.0.dir;
        let device = self.repo.device();
        let name = entry.directory_name();
        if entry_type(dir, &name, device)? != FileType::Directory {
            return Err(StoreError::UnexpectedEntry);
        }
        let trash = ensure_directory(dir, TRASH, device)?;
        fs::renameat_with(dir, &name, &trash, &name, RenameFlags::NOREPLACE)?;
        fs::fsync(&trash)?;
        fs::fsync(dir)?;
        Ok(())
    }

    /// Deletes all snapshots that have already been moved to `.trash/`.
    ///
    /// # Errors
    ///
    /// Fails if trash is unsafe or a filesystem operation fails.
    pub fn reap_trash(&self) -> Result<(), StoreError> {
        let device = self.repo.device();
        if let Some(trash) = optional(open_child(&self.repo.0.dir, TRASH, device))? {
            clear_directory(&trash, device)?;
            fs::fsync(&trash)?;
        }
        Ok(())
    }

    /// Retires a deleted repository's directory if it contains only publisher housekeeping.
    ///
    /// This must be called only after verifying that the authoritative repository
    /// row is absent. Unknown entries prevent retirement. Once retirement is
    /// durable, a failed cleanup is left for the next `repositories()` scan.
    ///
    /// # Errors
    ///
    /// Fails if housekeeping entries cannot be safely removed or the directory
    /// cannot be durably retired.
    pub fn remove_if_empty(&self) -> Result<bool, StoreError> {
        self.remove_if_empty_with(|| {})
    }

    pub(super) fn remove_if_empty_with(
        &self,
        before_rmdir: impl FnOnce(),
    ) -> Result<bool, StoreError> {
        let dir = &self.repo.0.dir;
        let device = self.repo.device();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if dot_entry(name) {
                continue;
            }
            match name.to_str() {
                Ok(LOCK | GC | GC_TMP | CURRENT_TMP) => {}
                Ok(TRASH) => {
                    let trash = open_child(dir, TRASH, device)?;
                    for entry in Dir::read_from(&trash)? {
                        if !dot_entry(entry?.file_name()) {
                            return Ok(false);
                        }
                    }
                }
                _ => return Ok(false),
            }
        }
        unlink_checked(dir, GC, FileType::RegularFile, device)?;
        unlink_checked(dir, GC_TMP, FileType::RegularFile, device)?;
        unlink_checked(dir, CURRENT_TMP, FileType::Symlink, device)?;
        optional(fs::unlinkat(dir, TRASH, AtFlags::REMOVEDIR).map_err(StoreError::from))?;
        fs::fsync(dir)?;

        // Never unlink an active lock from a repository that is still visible
        // by its ID: a competing opener could create a second lock inode.
        let published = &self.repo.0.published;
        let retired = format!("{RETIRED_PREFIX}{}-{:016x}", self.repo.0.name, nonce());
        fs::renameat_with(
            published,
            self.repo.0.name.as_str(),
            published,
            retired.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        fs::fsync(published)?;
        if let Err(error) = reap_retired_with(published, &retired, device, before_rmdir) {
            tracing::warn!(%error, retired = %retired, "could not reap retired repository directory");
        }
        Ok(true)
    }
}

pub(super) fn retired_name(name: &str) -> bool {
    name.strip_prefix(RETIRED_PREFIX)
        .is_some_and(|name| SnapshotName::parse_generation(name).is_ok())
}

pub(super) fn reap_retired(published: &OwnedFd, name: &str, device: Dev) -> Result<(), StoreError> {
    reap_retired_with(published, name, device, || {})
}

fn reap_retired_with(
    published: &OwnedFd,
    name: &str,
    device: Dev,
    before_rmdir: impl FnOnce(),
) -> Result<(), StoreError> {
    if let Some(retired) = optional(open_child(published, name, device))? {
        unlink_checked(&retired, LOCK, FileType::RegularFile, device)?;
        before_rmdir();
        optional(fs::unlinkat(published, name, AtFlags::REMOVEDIR).map_err(StoreError::from))?;
        fs::fsync(published)?;
    }
    Ok(())
}

fn unlink_checked(
    dir: &OwnedFd,
    name: &str,
    kind: FileType,
    device: Dev,
) -> Result<(), StoreError> {
    match optional(entry_type(dir, name, device))? {
        Some(found) if found == kind => {
            optional(fs::unlinkat(dir, name, AtFlags::empty()).map_err(StoreError::from))?;
        }
        Some(_) => return Err(StoreError::UnexpectedEntry),
        None => {}
    }
    Ok(())
}
