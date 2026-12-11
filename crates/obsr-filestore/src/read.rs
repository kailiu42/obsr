use std::{
    fs::File,
    io::{Read, Seek as _},
    os::unix::fs::MetadataExt,
    time::SystemTime,
};

use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom, Take};
use tokio_util::io::ReaderStream;

use crate::{
    StoreError, Volume, VolumePath,
    volume::{blocking, open_regular},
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
            let file = open_regular(&parent, name, volume.0.device)?;
            let metadata = file.metadata()?;
            Ok(ObjectReader {
                file,
                len: metadata.len(),
                mtime: metadata.modified()?,
                ino: metadata.ino(),
            })
        })
        .await
    }
}

impl ObjectReader {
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
