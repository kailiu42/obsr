//! Client and shared protocol for the internal `obsr.sign.v1` gRPC service.

pub mod apk;
mod certificate;
mod client;
mod keyinfo;
pub mod openpgp;
#[cfg(feature = "sign-rpm")]
pub mod rpm;
#[cfg(feature = "sign-testing")]
pub mod testing;

/// Generated gRPC client, server, and wire types.
pub mod proto {
    tonic::include_proto!("obsr.sign.v1");
}

pub use certificate::{BoundCertificateError, validate_bound_certificate};
pub use client::{DEFAULT_SIGNER_TOKEN_PATH, SignClient};
pub use keyinfo::PublicKeyInfo;
pub use proto::SignPesignDigestsRequest;
