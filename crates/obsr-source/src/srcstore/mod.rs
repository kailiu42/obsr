//! The source shard's service and worker endpoints for `obsr.storage.v1`.

mod authorization;
mod branch;
pub mod collaboration;
mod commit;
pub(crate) mod cpu;
mod diff;
mod diff_command;
mod expand;
mod layers;
mod multibuild;
mod plan;
pub mod release;
pub(crate) mod routes;
mod scmsync;
mod search;
mod services;
mod snapshot;
mod state;

#[cfg(feature = "testing")]
pub(crate) use layers::LayerFixture;
pub use routes::router;
pub use search::SourceProjectionError;
pub use state::{InvalidSourceShard, SrcstoreState};

/// Size of a newly published source blob, attached to the successful upload response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BytesWritten(pub u64);
