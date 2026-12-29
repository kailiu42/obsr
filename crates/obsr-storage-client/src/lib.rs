//! Shard-aware clients and shared types for the `obsr.storage.v1` HTTP protocol.
//!
//! Use [`StorageClient`] for service identity, [`RunnerClient`] for source service
//! attempts, and [`worker`] for job capabilities.
//! RFC-0001 §§4, 6, 10.

#[cfg(feature = "buildinfo")]
pub mod buildinfo;
pub mod cache;
mod client;
mod credentials;
#[cfg(all(feature = "layer-tree", unix))]
pub mod layer_tree;
pub mod routes;
mod routing;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "sign")]
pub mod sign;
pub mod v1;
pub mod worker;

pub use client::{
    ClientError, HttpError, LayerUploadError, PreparedInputs, RunnerClient, ScmsyncUploadError,
    StorageClient,
};
pub use credentials::{ServiceToken, ServiceTokenError};
pub mod scc;
pub use routing::{
    CatalogError, CatalogFuture, ProjectPlacement, RoutingError, RoutingOptions, ShardCatalog,
    ShardRouter,
};
pub use v1::{BlobInfo, ShardDescription, ShardEndpoint, ShardId, ShardKind};
