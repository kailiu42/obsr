//! Pure Yocto plan validation, scheduling decisions, and result reconciliation.
//!
//! Scope histories, plans, and leases to a single composition repository and
//! architecture. The caller owns decompression, artifact byte verification,
//! and the fenced transaction that atomically applies the returned decisions.

pub mod batch;
pub mod context;
mod digest;
pub mod impact;
pub mod plan;
pub mod result;
pub mod wave;
