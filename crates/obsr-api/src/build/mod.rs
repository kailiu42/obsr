//! Build result and log reads shared by the HTTP APIs.

pub(crate) mod access;
mod error;
mod reads;

pub use error::BuildReadError;
pub(crate) use reads::reads;
pub use reads::{BuildReads, LiveChunk, LogBody};
