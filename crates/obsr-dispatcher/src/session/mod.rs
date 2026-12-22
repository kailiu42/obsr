//! Worker control streams and their replica-local registrations.

mod actor;
mod registry;
mod worker_build;

pub use actor::open;
pub use registry::Registry;
