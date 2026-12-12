use std::{
    fs::File,
    io::{Read, Seek as _},
    os::unix::fs::MetadataExt,
    time::SystemTime,
};

use rustix::fs::FileType;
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
    mtime: SystemTime,
    ino: u64,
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
            mtime: metadata.modified()?,
            ino: metadata.ino(),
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
        self.mtime
    }

    /// Inode number on this volume.
    pub fn ino(&self) -> u64 {
        self.ino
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
