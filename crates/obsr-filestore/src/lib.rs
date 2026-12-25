//! Domain: `obsr-backend-core`.
//!
//! Owns local-volume storage primitives: durable atomic writes, same-volume
//! hard-link snapshots, streaming checksums, quotas, and garbage-collection marks.
//! Content-addressed objects retain their content mtime. GC measures the
//! grace period from the later of mtime and inode change time (ctime).
//!
//! On a repository volume, [`Volume`] owns the build and upload namespaces.
//! Only [`PublishArea`] writes `published/`, and it accesses `build/` read-only.
//! Repostore recovery and GC do not traverse `published/`; downloads use
//! [`Volume::open_published`] without taking the publisher's locks.
//!
//! RFC-0001 §§4–6; OBSR-10.

mod append;
mod digest;
mod error;
mod gc;
pub mod layout;
mod path;
mod published;
mod read;
mod scan;
mod snapshot;
pub mod tree;
mod volume;
mod write;

pub use append::AppendOutcome;
pub use error::StoreError;
pub use gc::{MIN_GC_GRACE, SweepStats};
pub use path::VolumePath;
pub use published::{
    BuildReader, PrpDir, PrpLock, PublishArea, PublishedEntry, PublishedFormat, PublishedKind,
    PublishedListEntry, PublishedPath, SealedSnapshot, SnapshotEntry, SnapshotName, StagedSnapshot,
};
pub use read::{LockedObject, ObjectIdentity, ObjectReader, ObjectStream};
pub use scan::DirectoryEntry;
pub use volume::{FilesystemUsage, Volume, VolumeIdentity, VolumeOptions};
pub use write::{NewObject, ObjectInfo, ObjectWriter, WriteOutcome};
