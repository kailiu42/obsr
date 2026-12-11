//! The source shard's service and worker endpoints for `obsr.storage.v1`.

mod routes;
mod state;

pub use routes::router;
pub use state::{InvalidSourceShard, SrcstoreState};
