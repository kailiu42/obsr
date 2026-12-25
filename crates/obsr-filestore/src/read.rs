use std::{
    fs::File,
    io::{Read, Seek as _},
    os::unix::fs::MetadataExt,
    time::{Duration, SystemTime},
};

use rustix::fs::{self, AtFlags, FileType};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom, Take};
use tokio_util::io::ReaderStream;

use crate::{
    StoreError, Volume, VolumePath,
    tree::stat_mtime,
    volume::{blocking, entry_stat, open_regular},
};

/// A byte stream bounded to the selected interval of an open object.
pub type ObjectStream = ReaderStream<Take<tokio::fs::File>>;

/// A regular file pinned by its open descriptor, even if its path is replaced.
#[derive(Debug)]
pub struct ObjectReader {
    file: File,
    len: u64,
    identity: ObjectIdentity,
    allocated_bytes: u64,
}

/// An object snapshot for conditional removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectIdentity {
    device: u64,
    ino: u64,
    mtime: SystemTime,
    ctime: (i64, i64),
}

/// A regular file held under the volume's path lock.
pub struct LockedObject<'a>(&'a ObjectReader);

impl<'a> LockedObject<'a> {
    pub(crate) fn new(reader: &'a ObjectReader) -> Self {
        Self(reader)
    }

    /// Returns the current reader at its original file offset.
    pub fn reader(&self) -> &ObjectReader {
        self.0
    }

    /// Raises mtime to at least `required`, skipping ordinary refreshes smaller than `granularity`.
    ///
    /// A required timestamp always takes precedence over throttling.
    ///
    /// # Errors
    ///
    /// Fails if the filesystem cannot change the modification time.
    pub fn touch(
        &self,
        now: SystemTime,
        required: Option<SystemTime>,
        granularity: Duration,
    ) -> Result<(), StoreError> {
        let current = self.0.mtime();
        let required = required.filter(|&time| time > current);
        if required.is_some()
            || (now > current
                && now
                    .duration_since(current)
                    .is_ok_and(|age| age >= granularity))
        {
            self.0
                .file
                .set_modified(required.map_or(now, |time| now.max(time)))?;
        }
        Ok(())
    }
}

impl Volume {
    /// Opens a regular object without following symlinks.
    ///
    /// # Errors
    ///
    /// Fails if the object is missing, is not a regular in-volume file, or cannot be opened.
    pub async fn open_object(&self, path: &VolumePath) -> Result<ObjectReader, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            ObjectReader::new(open_regular(&parent, name, volume.0.device)?)
        })
        .await
    }

    /// Opens a regular object and runs the operation while excluding publication and removal.
    ///
    /// The callback runs on the blocking pool and must not reenter volume mutation methods.
    ///
    /// # Errors
    ///
    /// Returns any error opening the object or returned by the callback.
    pub async fn with_object<T: Send + 'static>(
        &self,
        path: &VolumePath,
        operation: impl FnOnce(LockedObject<'_>) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<(ObjectReader, T), StoreError> {
        let locks = self.lock_path(path).await;
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            let reader = ObjectReader::new(open_regular(&parent, name, volume.0.device)?)?;
            let result = operation(LockedObject::new(&reader))?;
            Ok((reader, result))
        })
        .await
    }

    /// Removes a regular object only if its inode and timestamps still match the snapshot.
    ///
    /// Returns `false` when the path is missing or was modified since inspection.
    ///
    /// # Errors
    ///
    /// Fails on unsafe paths or filesystem errors.
    pub async fn remove_if_unchanged(
        &self,
        path: &VolumePath,
        expected: ObjectIdentity,
    ) -> Result<bool, StoreError> {
        let locks = self.lock_path(path).await;
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = path.split_parent();
            let parent = match volume.open_directory(parent) {
                Ok(parent) => parent,
                Err(StoreError::NotFound) => return Ok(false),
                Err(error) => return Err(error),
            };
            let stat = match entry_stat(&parent, name, volume.0.device) {
                Ok(stat) => stat,
                Err(StoreError::NotFound) => return Ok(false),
                Err(error) => return Err(error),
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(StoreError::UnexpectedEntry);
            }
            if stat.st_dev != expected.device
                || stat.st_ino != expected.ino
                || stat_mtime(&stat)? != expected.mtime
                || (i128::from(stat.st_ctime), i128::from(stat.st_ctime_nsec))
                    != (i128::from(expected.ctime.0), i128::from(expected.ctime.1))
            {
                return Ok(false);
            }
            fs::unlinkat(&parent, name, AtFlags::empty())?;
            fs::fsync(parent)?;
            Ok(true)
        })
        .await
    }

    /// Returns modification times of regular objects in input order without opening the files.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if an object is missing,
    /// [`StoreError::UnexpectedEntry`] if a path names a non-regular object,
    /// or an error if the path cannot be inspected within the volume.
    pub async fn object_mtimes(
        &self,
        paths: Vec<VolumePath>,
    ) -> Result<Vec<SystemTime>, StoreError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let volume = self.clone();
        blocking(move || {
            let mut directory = None;
            let mut mtimes = Vec::with_capacity(paths.len());
            for path in &paths {
                let (parent, name) = path.split_parent();
                let dir = match directory {
                    Some((previous, ref dir)) if previous == parent => dir,
                    _ => &directory.insert((parent, volume.open_directory(parent)?)).1,
                };
                let stat = entry_stat(dir, name, volume.0.device)?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(StoreError::UnexpectedEntry);
                }
                mtimes.push(stat_mtime(&stat)?);
            }
            Ok(mtimes)
        })
        .await
    }
}

impl ObjectReader {
    pub(crate) fn new(file: File) -> Result<Self, StoreError> {
        let metadata = file.metadata()?;
        Ok(Self {
            file,
            len: metadata.len(),
            identity: ObjectIdentity {
                device: metadata.dev(),
                ino: metadata.ino(),
                mtime: metadata.modified()?,
                ctime: (metadata.ctime(), metadata.ctime_nsec()),
            },
            allocated_bytes: metadata.blocks().saturating_mul(512),
        })
    }

    /// Length at open time, in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the object has zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Modification time at open time.
    pub fn mtime(&self) -> SystemTime {
        self.identity.mtime
    }

    /// Inode number on this volume.
    pub fn ino(&self) -> u64 {
        self.identity.ino
    }

    /// Snapshot used to compare against the current entry during removal.
    pub fn identity(&self) -> ObjectIdentity {
        self.identity
    }

    /// On-disk bytes allocated to this file, including any application metadata.
    pub fn allocated_bytes(&self) -> u64 {
        self.allocated_bytes
    }

    /// Borrows the read-only descriptor for positioned reads.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Consumes the reader and returns the pinned, read-only file descriptor.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }

    /// Hashes the pinned descriptor and returns it rewound for a subsequent range read.
    ///
    /// # Errors
    ///
    /// Fails if the open file cannot be read or rewound.
    pub async fn sha256(mut self) -> Result<(Self, [u8; 32]), StoreError> {
        blocking(move || {
            let digest = hash_file(&mut self.file)?;
            self.file.rewind()?;
            Ok((self, digest))
        })
        .await
    }

    /// Streams exactly `length` bytes starting at `offset`.
    ///
    /// # Errors
    ///
    /// Fails if the interval extends beyond the open object's length or seeking fails.
    pub async fn range(self, offset: u64, length: u64) -> Result<ObjectStream, StoreError> {
        if length > self.len || offset > self.len - length {
            return Err(StoreError::InvalidRange);
        }
        let mut file = tokio::fs::File::from_std(self.file);
        if offset != 0 && length != 0 {
            file.seek(SeekFrom::Start(offset)).await?;
        }
        Ok(ReaderStream::new(file.take(length)))
    }
}

pub(crate) fn hash_file(mut file: impl Read) -> Result<[u8; 32], StoreError> {
    let mut sha256 = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok(sha256.finalize().into());
        }
        sha256.update(&buffer[..n]);
    }
}
