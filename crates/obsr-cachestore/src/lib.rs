//! Domain: `obsr-backend-core`.
//!
//! Immutable Yocto cache objects and the HTTP entry points for BitBake services.

mod footer;
pub mod gc;
mod routes;
mod store;

pub use routes::{BbservSessions, router};
pub use store::{CacheCandidate, CacheObject, CacheStore, CacheUsage};

/// Exercises the production parser on arbitrary on-disk footer bytes.
#[doc(hidden)]
pub use footer::fuzz_footer;
