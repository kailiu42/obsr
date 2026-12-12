//! Domain: `obsr-backend-core`.
//!
//! Owns the versioned `obsr.worker.v1` protobuf contract, generated Rust bindings,
//! and job capability token contract shared by the backend and worker.
//!
//! RFC-0001 §§4, 8; OBSR-7.

pub mod capability;
pub mod dataplane;

/// Maximum encoded size of a worker gateway message, including large buildinfo XML.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub mod worker {
    //! Dispatcher and worker wire protocols.

    #[allow(clippy::all, clippy::pedantic, clippy::unwrap_used)]
    pub mod v1 {
        //! Generated `obsr.worker.v1` messages and gRPC bindings.

        tonic::include_proto!("obsr.worker.v1");
    }
}

mod redacted_debug;
