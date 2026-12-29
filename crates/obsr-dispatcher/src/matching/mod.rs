//! Admits jobs based on their effective control-plane resource policy.

mod policy;
mod profile;
#[cfg(test)]
mod tests;
#[cfg(kani)]
mod verification;

pub(crate) use policy::{
    JobLane, PackageRoute, RouteError, execution_class, has_retry_capacity, retry_floor,
    supports_check, supports_package_candidate, wait_reason, yocto_wait_reason,
};
pub use profile::profile;
pub(crate) use profile::supports_yocto;
