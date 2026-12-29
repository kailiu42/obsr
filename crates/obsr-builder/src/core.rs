// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure validation and state transitions shared by builder drivers.

#[cfg(target_os = "linux")]
pub(crate) mod alpine;
#[cfg(target_os = "linux")]
pub(crate) mod arch;
pub mod debian;
mod limits;
mod manifest;
mod order;
mod session;
mod validate;

#[cfg(kani)]
mod proofs;
#[cfg(test)]
pub(crate) mod tests;

pub use limits::{Budget, checked_chunk_end, checked_span};
pub(crate) use manifest::optional_empty_pesign_handoff;
pub use manifest::{validate_manifest, validate_output_name};
pub use session::{SessionError, SessionState, StartDisposition};
#[cfg(target_os = "linux")]
pub(crate) use validate::validate_install_start;
#[cfg(target_os = "linux")]
pub(crate) use validate::{BASE_FEATURES, PESIGN_RECIPE, PESIGN_REQUEST_SUFFIX};
pub use validate::{
    PESIGN_HANDOFF_FEATURE, PESIGN_REPACKAGE_FEATURE, SUPPORTED_FEATURES, TrustedProfile,
    ValidatedSource, ValidatedSpec, debian_arch, is_arch_binary, recipe_format, validate,
};

use obsr_proto::builder::CodecError;
use thiserror::Error;

const MAX_INPUT_COUNT: usize = 8_192;

/// A build specification or result violates the native builder contract.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// The raw specification exceeds the protocol frame limit.
    #[error("builder spec exceeds the wire size limit")]
    SpecTooLarge,
    /// The supplied digest does not match the exact Start payload.
    #[error("builder spec SHA-256 mismatch")]
    SpecDigest,
    /// The wire decoder rejected the authenticated payload.
    #[error(transparent)]
    Wire(#[from] CodecError),
    /// A required field is missing or malformed.
    #[error("invalid builder spec field: {0}")]
    Invalid(&'static str),
    /// The selected execution or bootstrap profile is not trusted for this run.
    #[error("builder profile does not match the trusted profile")]
    Profile,
    /// The build requires behavior unsupported by the native builder.
    #[error("unsupported builder operation: {0}")]
    Unsupported(&'static str),
    /// An ID, name, or directive occurs more than once.
    #[error("duplicate builder input: {0}")]
    Duplicate(&'static str),
    /// A reference does not designate a valid object.
    #[error("invalid builder object reference in {0}")]
    Reference(&'static str),
    /// A blob range lies outside the read-only object file.
    #[error("builder object lies outside the read-only object file")]
    ObjectRange,
    /// Optional OBS manifest verification failed.
    #[error("OBS source manifest checksum mismatch")]
    SourceManifest,
    /// A required hard limit is zero or cannot be represented.
    #[error("invalid builder resource limit: {0}")]
    Limit(&'static str),
    /// The dependency graph does not use original dependency indices.
    #[error("invalid builder dependency graph")]
    DependencyGraph,
    /// The result manifest violates the output contract.
    #[error("invalid builder result manifest: {0}")]
    Manifest(&'static str),
}

/// Resolved bootstrap directives, using object IDs from this build's inputs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bootstrap {
    /// Packages to unpack before initialization of the package database.
    pub preinstall: Vec<u64>,
    /// Additional packages to unpack during VM preparation only.
    pub vminstall: Vec<u64>,
    /// Bootstrap packages whose scripts should be run.
    pub runscripts: Vec<u64>,
}
