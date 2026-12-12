//! Domain: `obsr-backend-core`.
//!
//! Owns local-volume storage primitives: durable atomic writes, same-volume
//! hard-link snapshots, streaming checksums, quotas, and garbage-collection marks.
//! Content-addressed objects retain their content mtime. GC measures the
//! grace period from the later of mtime and inode change time (ctime).
//!
//! RFC-0001 §§4–6; OBSR-10.

mod append;
mod digest;
mod error;
mod gc;
pub mod layout;
mod path;
mod read;
mod snapshot;
pub mod tree;
mod volume;
mod write;

pub use append::AppendOutcome;
pub use error::StoreError;
pub use gc::{MIN_GC_GRACE, SweepStats};
pub use path::VolumePath;
pub use read::{ObjectReader, ObjectStream};
pub use volume::{Volume, VolumeIdentity, VolumeOptions};
pub use write::{ObjectInfo, ObjectWriter, WriteOutcome};
