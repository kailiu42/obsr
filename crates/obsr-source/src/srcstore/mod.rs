//! The source shard's service and worker endpoints for `obsr.storage.v1`.

mod commit;
pub(crate) mod cpu;
mod expand;
pub(crate) mod routes;
mod state;

pub use routes::router;
pub use state::{InvalidSourceShard, SrcstoreState};

/// Size of a newly published source blob, attached to the successful upload response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BytesWritten(pub u64);
