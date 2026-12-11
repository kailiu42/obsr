//! Request authentication and the principal consumed by authorization policies.

mod bearer;
pub(crate) mod identity;
mod principal;
pub(crate) mod well_known;

pub(crate) use bearer::Bearer;
pub use principal::{Credential, Principal, PrincipalKind};

/// Credential requirement for an API route.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuthPolicy {
    /// Neither requires nor consumes credentials.
    Public,
    /// Allows requests without credentials only when instance configuration permits it.
    AnonymousIfAllowed,
    /// Ignores credentials and requires instance configuration to allow anonymous access.
    AnonymousOnly,
    /// Requires a verified credential and mapped OBSR identity.
    #[default]
    Authenticated,
}
