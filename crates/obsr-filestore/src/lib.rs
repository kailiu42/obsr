//! Domain: `obsr-backend-core`.
//!
//! Owns local-volume storage primitives: durable atomic writes, same-volume
//! hard-link snapshots, streaming checksums, quotas, and garbage-collection marks.
//!
//! RFC-0001 §§4–6; OBSR-10.

mod error;
mod gc;
mod path;
mod read;
mod snapshot;
mod volume;
mod write;

pub use error::StoreError;
pub use gc::{MIN_GC_GRACE, SweepStats};
pub use path::VolumePath;
pub use read::{ObjectReader, ObjectStream};
pub use volume::{Volume, VolumeIdentity, VolumeOptions};
pub use write::{ObjectInfo, ObjectWriter, WriteOutcome};
