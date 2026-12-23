//! Domain: `obsr-backend-core`.
//!
//! Owns source revisions, `srcmd5`, source expansion and diffs, source-service
//! output persistence, and the `srcstore` service.
//!
//! RFC-0001 §§4, 6; OBSR-10 and OBSR-17.

pub mod buildconfig;
mod commitinfo;
#[cfg(test)]
mod commitinfo_pg;
mod link;
pub mod manifest;
pub mod package_meta;
pub mod placement;
mod revision;
pub mod srcstore;
#[cfg(feature = "testing")]
pub mod testing;
