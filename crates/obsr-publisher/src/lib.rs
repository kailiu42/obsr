//! Domain: `obsr-backend-core`.
//!
//! Owns repository metadata generation and atomic publication of downloadable
//! repository snapshots.
//!
//! RFC-0001 §§4, 11; OBSR-22.

mod debian;
mod gc;
mod metadata;
mod policy;
mod reconcile;
mod repo_file;
mod requests;
mod round;
mod search;
mod select;
mod sign;
mod yocto;

#[cfg(feature = "testing")]
pub mod testing;

pub use requests::{PreparedPublisher, Publisher};

const PUBLISH_REQUEST: &str = "publish-request";
