//! Domain: `obsr-backend-core`.
//!
//! Owns the versioned `obsr.worker.v1` and private `obsr.builder.v1` protobuf
//! contracts, generated bindings, and job capability token contract.
//!
//! RFC-0001 §§4, 8; OBSR-7.

pub mod builder;
pub mod capability;
pub mod dataplane;
pub mod recipe_check;
pub mod yocto;

/// Maximum encoded size of a worker gateway message, including large buildinfo XML.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum worker ID byte length accepted by registration and storage.
pub const MAX_WORKER_ID_BYTES: usize = 128;

/// Maximum size of the public PEM returned by `ProjectCertificate.Get`.
pub const MAX_PROJECT_CERTIFICATE_PEM_BYTES: usize = 16 * 1024;

/// Maximum size of the armored OpenPGP key returned by `ProjectPublicKey.Get`.
pub const MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES: usize = 65_536;

/// Minimum negotiated revision for resource grants, telemetry and rejection.
/// This is a feature threshold, not the revision supported by either peer.
pub const RESOURCE_PROTOCOL_REVISION: u32 = 2;

/// Minimum negotiated revision for reporting ProjectBoot failures.
pub const PROJECT_BOOT_PROTOCOL_REVISION: u32 = 3;

/// Minimum negotiated revision for Yocto assignments, progress and results.
/// Also require [`YOCTO_CAPABILITY`]; revision 3 alone does not imply support.
pub const YOCTO_PROTOCOL_REVISION: u32 = 3;

/// Exact `Hello.capabilities` entry for Yocto protocol support.
pub const YOCTO_CAPABILITY: &str = "yocto";

/// Maximum length of resource telemetry evidence in UTF-8 bytes.
pub const MAX_EVIDENCE_BYTES: usize = 4 * 1024;

pub mod worker {
    //! Dispatcher and worker wire protocols.

    #[allow(clippy::all, clippy::pedantic, clippy::unwrap_used)]
    pub mod v1 {
        //! Generated `obsr.worker.v1` messages and gRPC bindings.

        tonic::include_proto!("obsr.worker.v1");
    }
}

mod redacted_debug;
