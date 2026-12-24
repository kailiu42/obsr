//! Domain: `obsr-backend-core`.
//!
//! Serves authenticated digest signing and manages encrypted OpenPGP project keys.
//!
//! RFC-0001 §§4, 10; OBSR-21.

mod auth;
mod backend;
mod cache;
mod envelope;
mod import;
mod keys;
mod project_cert;
mod rsa_key;
mod service;

pub use auth::SignerAuthLayer;
pub use service::{GlobalKeyMode, Signer, SignerSetupError};
