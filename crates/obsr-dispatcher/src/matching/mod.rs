//! Admits jobs based on their effective control-plane resource policy.

mod policy;
mod profile;
#[cfg(test)]
mod tests;
#[cfg(kani)]
mod verification;

pub(crate) use policy::{admit, execution_class, wait_reason};
pub use profile::profile;
