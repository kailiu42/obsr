use std::{error::Error, io};

use rustix::io::Errno;
use thiserror::Error;

/// A local volume operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The input is not a valid confined volume path.
    #[error("invalid volume path")]
    InvalidPath,
    /// A path component is a link or an unexpected filesystem type.
    #[error("unexpected filesystem entry type")]
    UnexpectedEntry,
    /// The path does not exist.
    #[error("volume entry not found")]
    NotFound,
    /// The target already exists and this operation cannot replace it.
    #[error("volume entry already exists")]
    AlreadyExists,
    /// The configured identity is invalid or does not match this volume.
    #[error("invalid or mismatched volume identity")]
    InvalidIdentity,
    /// Another process or volume handle holds the lock.
    #[error("volume is already locked")]
    Locked,
    /// An operation would cross the volume's filesystem boundary.
    #[error("volume entry is on another filesystem")]
    CrossDevice,
    /// The requested byte interval is outside the object.
    #[error("invalid object byte range")]
    InvalidRange,
    /// The object exceeded its configured maximum size.
    #[error("object exceeds the size limit")]
    ObjectTooLarge,
    /// Reservation or filesystem capacity prevented a write.
    #[error("insufficient volume space")]
    InsufficientSpace,
    /// A prior failed or cancelled chunk made this writer unusable.
    #[error("object write is incomplete")]
    IncompleteWrite,
    /// The supplied bytes do not match their expected SHA-256.
    #[error("object SHA-256 does not match")]
    DigestMismatch,
    /// The content-addressed name already holds an object with different content.
    #[error("content address collision")]
    Collision,
    /// A sweep was requested with less than the required safety window.
    #[error("garbage collection requires a grace period of at least 24 hours")]
    GraceTooShort,
    /// The authoritative reference lookup failed.
    #[error("checking for object references failed")]
    Reference(#[source] Box<dyn Error + Send + Sync>),
    /// The filesystem reported an error.
    #[error("volume I/O failed")]
    Io(#[source] io::Error),
    /// The runtime could not finish a blocking filesystem operation.
    #[error("volume I/O task failed")]
    Task(#[from] tokio::task::JoinError),
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => Self::NotFound,
            Some(Errno::EXIST) => Self::AlreadyExists,
            Some(Errno::LOOP | Errno::NOTDIR | Errno::ISDIR) => Self::UnexpectedEntry,
            Some(Errno::XDEV) => Self::CrossDevice,
            Some(Errno::NOSPC | Errno::DQUOT) => Self::InsufficientSpace,
            _ => Self::Io(error),
        }
    }
}

impl From<Errno> for StoreError {
    fn from(error: Errno) -> Self {
        io::Error::from(error).into()
    }
}
