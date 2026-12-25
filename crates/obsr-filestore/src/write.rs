use std::{
    fmt,
    fs::{File, FileTimes},
    io::Write,
    os::fd::OwnedFd,
    os::unix::fs::MetadataExt,
    sync::Arc,
    time::SystemTime,
};

use bytes::Bytes;
use md5::{Digest, Md5};
use rustix::{
    fs::{self, AtFlags, FileType, RenameFlags},
    io::Errno,
};
use sha2::Sha256;

use crate::{
    LockedObject, ObjectReader, StoreError, Volume, VolumePath,
    read::hash_file,
    volume::{
        StageEntry, StageKind, blocking, check_destination, entry_stat, new_file, open_regular,
    },
};

/// Sizes and checksums of the object bytes accepted by a writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectInfo {
    /// MD5 for OBS-compatible filenames.
    pub md5: [u8; 16],
    /// SHA-256 for content verification.
    pub sha256: [u8; 32],
    /// Logical object size in bytes.
    pub size: u64,
}

/// Result of committing a content-addressed object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    /// The object was published at a previously unused address.
    Created,
    /// An identical object had its GC grace period renewed without changing its mtime.
    Deduplicated,
}

/// Result of creating an immutable object with a format-specific trailer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NewObject {
    /// No file previously occupied the destination.
    Created,
    /// A valid existing object was kept.
    Present,
    /// The existing object was invalid and replaced under the path lock.
    ReplacedInvalid,
}

/// An unpublished object with incremental checksums and automatic staging cleanup.
pub struct ObjectWriter {
    staged: Option<StagedFile>,
    md5: Md5,
    sha256: Sha256,
    size: u64,
}

struct StagedFile {
    file: File,
    entry: StageEntry,
}

impl Volume {
    /// Creates a staging file for a new object.
    ///
    /// # Errors
    ///
    /// Fails if the configured free-space reserve cannot be met or staging cannot be opened.
    pub async fn writer(&self) -> Result<ObjectWriter, StoreError> {
        let volume = self.clone();
        blocking(move || {
            let name = volume.next_stage_name();
            let file = {
                let _space = (volume.0.options.reserve_free_bytes > 0)
                    .then(|| volume.0.space.lock().expect("volume space mutex poisoned"));
                volume.check_free_space(0, 0)?;
                new_file(&volume.0.stage, &name)?
            };
            let entry = StageEntry::new(volume, name, StageKind::File);
            Ok(ObjectWriter {
                staged: Some(StagedFile { file, entry }),
                md5: Md5::new(),
                sha256: Sha256::new(),
                size: 0,
            })
        })
        .await
    }

    /// Appends format metadata and durably publishes a staged body without overwriting.
    ///
    /// The trailer counts against free space, but not the body size limit or checksums.
    /// If another file won publication, `keep_existing` inspects it under the same
    /// path lock used for conditional removal. It returns `true` to retain it,
    /// `false` to unlink an invalid object before publishing, or an error to abort.
    ///
    /// # Errors
    ///
    /// Fails for an incomplete writer, a writer belonging to another volume, an
    /// unsafe destination, insufficient space, an I/O error, or a callback error.
    pub async fn commit_new_with_trailer(
        &self,
        writer: ObjectWriter,
        path: &VolumePath,
        trailer: Vec<u8>,
        lease: Option<SystemTime>,
        keep_existing: impl FnOnce(LockedObject<'_>) -> Result<bool, StoreError> + Send + 'static,
    ) -> Result<NewObject, StoreError> {
        let mut staged = writer.staged.ok_or(StoreError::IncompleteWrite)?;
        if !Arc::ptr_eq(&self.0, &staged.entry.volume.0) {
            return Err(StoreError::CrossDevice);
        }
        let length = trailer.len() as u64;
        writer
            .size
            .checked_add(length)
            .ok_or(StoreError::ObjectTooLarge)?;
        let staged = blocking(move || {
            let volume = &staged.entry.volume;
            {
                let _space = (volume.0.options.reserve_free_bytes > 0)
                    .then(|| volume.0.space.lock().expect("volume space mutex poisoned"));
                volume.check_free_space(writer.size, length)?;
                staged.file.write_all(&trailer)?;
            }
            let now = SystemTime::now();
            staged
                .file
                .set_modified(lease.map_or(now, |lease| lease.max(now)))?;
            staged.file.sync_all()?;
            Ok(staged)
        })
        .await?;
        let locks = self.lock_path(path).await;
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let volume = &staged.entry.volume;
            let parent = volume.ensure_parent(&path)?;
            let name = path.split_parent().1;
            let link = || {
                fs::linkat(
                    &volume.0.stage,
                    &staged.entry.name,
                    &parent,
                    name,
                    AtFlags::empty(),
                )
            };
            let outcome = match link() {
                Ok(()) => NewObject::Created,
                Err(Errno::EXIST) => {
                    let existing =
                        ObjectReader::new(open_regular(&parent, name, volume.0.device)?)?;
                    if keep_existing(LockedObject::new(&existing))? {
                        return Ok(NewObject::Present);
                    }
                    fs::unlinkat(&parent, name, AtFlags::empty())?;
                    link()?;
                    NewObject::ReplacedInvalid
                }
                Err(error) => return Err(error.into()),
            };
            fs::fsync(parent)?;
            Ok(outcome)
        })
        .await
    }

    /// Renews the GC grace period of a regular object without changing its mtime or syncing it.
    ///
    /// The update serializes with sweep for this path. To establish a reference,
    /// renew the object before making the reference visible.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if the object is missing, or an error
    /// if the path is unsafe or the filesystem cannot update its timestamps.
    pub async fn renew(&self, path: &VolumePath) -> Result<(), StoreError> {
        let locks = self.lock_path(path).await;
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            let file = open_regular(&parent, name, volume.0.device)?;
            renew_ctime(&file)
        })
        .await
    }

    /// Publishes a hard link to an immutable content-addressed object within the volume.
    ///
    /// Both directories use the same `<md5>-<name>` basename. The expected
    /// size and SHA-256 are checked, and existing content is never replaced.
    /// Publication renews the destination's GC grace period and preserves
    /// the content mtime, including on the shared source inode.
    ///
    /// # Errors
    ///
    /// Fails if either path is invalid, the source is missing, the stored
    /// content disagrees with `info`, or the filesystem cannot publish the link.
    pub async fn link_content_addressed(
        &self,
        source: &VolumePath,
        destination: &VolumePath,
        name: &str,
        info: ObjectInfo,
    ) -> Result<WriteOutcome, StoreError> {
        let source = source.content_addressed(info.md5, name)?;
        let destination = destination.content_addressed(info.md5, name)?;
        let locks = self.lock_path(&destination).await;
        let volume = self.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = source.split_parent();
            let parent = volume.open_directory(parent)?;
            let name_in_stage = volume.next_stage_name();
            // Validate the staged inode, not an earlier descriptor that could
            // refer to a different inode if the source was replaced.
            fs::linkat(
                &parent,
                name,
                &volume.0.stage,
                &name_in_stage,
                AtFlags::empty(),
            )?;
            let entry = StageEntry::new(volume, name_in_stage, StageKind::File);
            let volume = &entry.volume;
            let file = open_regular(&volume.0.stage, &entry.name, volume.0.device)?;
            if file.metadata()?.len() != info.size || hash_file(&file)? != info.sha256 {
                return Err(StoreError::Collision);
            }
            let parent = volume.ensure_parent(&destination)?;
            let name = destination.split_parent().1;
            publish_content_address(
                &StagedFile { file, entry },
                &parent,
                name,
                info.size,
                info.sha256,
            )
        })
        .await
    }
}

impl ObjectWriter {
    /// Writes borrowed bytes and updates the size and both checksums.
    ///
    /// # Errors
    ///
    /// A quota or I/O error aborts the staged write. Cancelling an in-flight
    /// write also makes the writer unpublishable.
    pub async fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let size = self.next_size(bytes.len())?;
        if !bytes.is_empty() {
            self.append(Bytes::copy_from_slice(bytes), size).await?;
        }
        Ok(())
    }

    /// Writes an owned chunk without copying its contents.
    ///
    /// # Errors
    ///
    /// The same write, quota and cancellation rules as [`Self::write_chunk`] apply.
    pub async fn write_bytes(&mut self, bytes: Bytes) -> Result<(), StoreError> {
        let size = self.next_size(bytes.len())?;
        if !bytes.is_empty() {
            self.append(bytes, size).await?;
        }
        Ok(())
    }

    fn next_size(&mut self, length: usize) -> Result<u64, StoreError> {
        let stage = self.staged.as_ref().ok_or(StoreError::IncompleteWrite)?;
        let max = stage.entry.volume.0.options.max_object_bytes;
        let size = self
            .size
            .checked_add(length as u64)
            .filter(|size| max.is_none_or(|max| *size <= max));
        if let Some(size) = size {
            Ok(size)
        } else {
            self.staged = None;
            Err(StoreError::ObjectTooLarge)
        }
    }

    async fn append(&mut self, bytes: Bytes, size: u64) -> Result<(), StoreError> {
        // If the caller cancels, the worker still owns the staging file. It
        // will unlink it when it stops; the caller cannot publish partial data.
        let mut staged = self.staged.take().ok_or(StoreError::IncompleteWrite)?;
        let offset = self.size;
        // Keep the last accepted checksums in the writer until this chunk succeeds.
        let mut md5 = self.md5.clone();
        let mut sha256 = self.sha256.clone();
        let (staged, md5, sha256) = blocking(move || {
            let volume = &staged.entry.volume;
            {
                let _space = (volume.0.options.reserve_free_bytes > 0)
                    .then(|| volume.0.space.lock().expect("volume space mutex poisoned"));
                volume.check_free_space(offset, size - offset)?;
                staged.file.write_all(&bytes)?;
            }
            md5.update(&bytes);
            sha256.update(&bytes);
            Ok((staged, md5, sha256))
        })
        .await?;
        self.md5 = md5;
        self.sha256 = sha256;
        self.size = size;
        self.staged = Some(staged);
        Ok(())
    }

    /// Returns checksums and size for the bytes successfully written so far.
    pub fn info(&self) -> ObjectInfo {
        ObjectInfo {
            md5: self.md5.clone().finalize().into(),
            sha256: self.sha256.clone().finalize().into(),
            size: self.size,
        }
    }

    /// Durably replaces a regular file, without changing the inode held by existing readers.
    ///
    /// # Errors
    ///
    /// Fails on an incomplete upload, unexpected path type or filesystem error.
    /// Once publication starts, cancelling the future does not stop the atomic operation.
    pub async fn commit_replace(self, path: &VolumePath) -> Result<(), StoreError> {
        let mut staged = self.staged.ok_or(StoreError::IncompleteWrite)?;
        let locks = staged.entry.volume.lock_path(path).await;
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let volume = &staged.entry.volume;
            let parent = volume.ensure_parent(&path)?;
            let name = path.split_parent().1;
            check_destination(&parent, name, volume.0.device, FileType::RegularFile)?;
            staged.publish_replace(&parent, name)
        })
        .await
    }

    /// Verifies the staged bytes, syncs them, and renames the file without replacing a destination.
    ///
    /// The verifier receives a read-only descriptor before the file has any destination name.
    ///
    /// # Errors
    ///
    /// Fails on verification failure, an incomplete write, unsafe paths, an occupied
    /// destination, or a filesystem error. Once the rename starts it cannot be cancelled.
    pub async fn commit_new_verified<E>(
        self,
        path: &VolumePath,
        verify: impl FnOnce(&mut File) -> Result<(), E> + Send + 'static,
    ) -> Result<ObjectInfo, E>
    where
        E: From<StoreError> + Send + 'static,
    {
        let info = self.info();
        let staged = self.staged.ok_or(StoreError::IncompleteWrite)?;
        let mut staged = tokio::task::spawn_blocking(move || {
            let volume = &staged.entry.volume;
            let mut reader = open_regular(&volume.0.stage, &staged.entry.name, volume.0.device)?;
            if reader.metadata().map_err(StoreError::from)?.len() != info.size {
                return Err(StoreError::IncompleteWrite.into());
            }
            verify(&mut reader)?;
            staged.file.sync_all().map_err(StoreError::from)?;
            Ok::<_, E>(staged)
        })
        .await
        .map_err(StoreError::from)??;

        // Verification can scan a large source, so take the tree/path locks only for publication.
        let locks = staged.entry.volume.lock_path(path).await;
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let parent = staged.entry.volume.ensure_parent(&path)?;
            let name = path.split_parent().1;
            staged
                .entry
                .publish(&parent, name, RenameFlags::NOREPLACE)?;
            Ok(info)
        })
        .await
        .map_err(E::from)
    }

    /// Durably replaces a file only if it still names the pinned regular file.
    ///
    /// Returns `false` without publishing if another writer replaced the inode.
    /// The descriptor stays open through comparison and rename to prevent inode reuse.
    ///
    /// # Errors
    ///
    /// Fails if the path is missing, either file is not regular, or publication fails.
    /// Once publication starts, cancelling the future does not stop the atomic operation.
    pub async fn commit_replace_if_current(
        self,
        path: &VolumePath,
        pinned: File,
    ) -> Result<bool, StoreError> {
        let mut staged = self.staged.ok_or(StoreError::IncompleteWrite)?;
        let locks = staged.entry.volume.lock_path(path).await;
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let volume = &staged.entry.volume;
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            let current = entry_stat(&parent, name, volume.0.device)?;
            let expected = fs::fstat(&pinned)?;
            if [current.st_mode, expected.st_mode]
                .into_iter()
                .any(|mode| FileType::from_raw_mode(mode) != FileType::RegularFile)
            {
                return Err(StoreError::UnexpectedEntry);
            }
            if current.st_dev != expected.st_dev || current.st_ino != expected.st_ino {
                return Ok(false);
            }
            staged.publish_replace(&parent, name)?;
            Ok(true)
        })
        .await
    }

    /// Publishes an object as `<md5>-<name>`, never overwriting an existing address.
    ///
    /// # Errors
    ///
    /// Fails if the upload was aborted, the name is invalid, the existing
    /// content differs, or the volume cannot finish the operation. Once
    /// publication starts, cancelling the future does not stop it.
    pub async fn commit_content_addressed(
        self,
        dir: &VolumePath,
        name: &str,
    ) -> Result<WriteOutcome, StoreError> {
        let Self {
            staged,
            md5,
            sha256,
            size,
        } = self;
        let staged = staged.ok_or(StoreError::IncompleteWrite)?;
        let path = dir.content_addressed(md5.finalize().into(), name)?;
        staged
            .publish_at(path, size, sha256.finalize().into())
            .await
    }

    /// Verifies the staged SHA-256 and durably publishes at `path` without replacing any object.
    ///
    /// Even when the path already exists, the staged bytes must match `expected_sha256`.
    /// An identical existing object is retained and its GC grace period renewed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] for a mismatched upload, or
    /// [`StoreError::Collision`] if different content already exists at `path`.
    /// An incomplete upload, unsafe path or filesystem error also prevents publication.
    /// Once publication starts it cannot be cancelled.
    pub async fn commit_verified_sha256(
        self,
        path: &VolumePath,
        expected_sha256: [u8; 32],
    ) -> Result<WriteOutcome, StoreError> {
        let staged = self.staged.ok_or(StoreError::IncompleteWrite)?;
        let actual: [u8; 32] = self.sha256.finalize().into();
        if actual != expected_sha256 {
            return Err(StoreError::DigestMismatch);
        }
        staged
            .publish_at(path.clone(), self.size, expected_sha256)
            .await
    }
}

impl StagedFile {
    async fn publish_at(
        self,
        path: VolumePath,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<WriteOutcome, StoreError> {
        let locks = self.entry.volume.lock_path(&path).await;
        blocking(move || {
            let _locks = locks;
            let parent = self.entry.volume.ensure_parent(&path)?;
            let name = path.split_parent().1;
            publish_content_address(&self, &parent, name, size, sha256)
        })
        .await
    }

    fn publish_replace(&mut self, parent: &OwnedFd, name: &str) -> Result<(), StoreError> {
        self.file.set_modified(SystemTime::now())?;
        self.file.sync_all()?;
        self.entry.publish(parent, name, RenameFlags::empty())
    }
}

impl fmt::Debug for ObjectWriter {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ObjectWriter")
            .field("size", &self.size)
            .field("active", &self.staged.is_some())
            .finish_non_exhaustive()
    }
}

fn publish_content_address(
    staged: &StagedFile,
    parent: &OwnedFd,
    name: &str,
    size: u64,
    sha256: [u8; 32],
) -> Result<WriteOutcome, StoreError> {
    let volume = &staged.entry.volume;
    let existing = match open_regular(parent, name, volume.0.device) {
        Ok(existing) => existing,
        Err(StoreError::NotFound) => {
            renew_ctime(&staged.file)?;
            staged.file.sync_all()?;
            match fs::linkat(
                &volume.0.stage,
                &staged.entry.name,
                parent,
                name,
                AtFlags::empty(),
            ) {
                Ok(()) => {
                    fs::fsync(parent)?;
                    return Ok(WriteOutcome::Created);
                }
                Err(Errno::EXIST) => open_regular(parent, name, volume.0.device)?,
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error),
    };
    let metadata = existing.metadata()?;
    let source = staged.file.metadata()?;
    let same_inode = source.ino() == metadata.ino() && source.dev() == metadata.dev();
    if metadata.len() != size || (!same_inode && hash_file(&existing)? != sha256) {
        return Err(StoreError::Collision);
    }
    renew_ctime(&existing)?;
    existing.sync_all()?;
    fs::fsync(parent)?;
    Ok(WriteOutcome::Deduplicated)
}

fn renew_ctime(file: &File) -> Result<(), StoreError> {
    // Explicitly setting atime advances ctime but leaves the mtime exposed
    // in every revision listing that shares this inode untouched.
    file.set_times(FileTimes::new().set_accessed(SystemTime::now()))?;
    Ok(())
}
