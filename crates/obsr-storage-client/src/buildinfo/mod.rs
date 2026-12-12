//! Client and shared protocol for the internal `obsr.buildinfo.v1` gRPC service.

mod client;

/// Generated gRPC client and wire types, plus server types with `grpc-server`.
pub mod proto {
    tonic::include_proto!("obsr.buildinfo.v1");
}

pub use client::{BuildInfoClient, DEFAULT_BUILDINFO_TOKEN_PATH};

/// Maximum recipe upload, matching the API's default request body limit.
pub const MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum encoded request size, including protobuf fields besides the upload.
pub const MAX_REQUEST_BYTES: usize = MAX_UPLOAD_BYTES + 64 * 1024;

/// Maximum encoded response size.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
