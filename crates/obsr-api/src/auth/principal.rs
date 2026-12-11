use obsr_model::types::{GlobalRole, Login};
use obsr_oidc::VerifiedToken;

/// How the identity provider mapped an authenticated request to a local account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalKind {
    /// The account was resolved from the user's OIDC login claim and binding.
    Human,
    /// The account was resolved from a configured OAuth client login and binding.
    Machine,
}

/// Routes accept either a bearer token or a server-side browser session, never both.
#[derive(Clone, Debug)]
pub enum Credential {
    /// The token verified for this request, not a credential from the identity cache.
    Bearer(VerifiedToken),
    /// A live browser session verified against PostgreSQL.
    Session,
}

/// The local identity and explicit privileges associated with a request.
#[derive(Clone, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "keep authenticated principals inline"
)]
pub enum Principal {
    /// The route allowed access without credentials.
    Anonymous,
    /// An active local account associated with a verified credential.
    User {
        /// Immutable local account ID.
        user_id: i64,
        /// Immutable local OBS login.
        login: Login,
        /// Explicitly assigned roles; excludes the implicit `User` role.
        global_roles: Vec<GlobalRole>,
        /// The mapping used for this request.
        kind: PrincipalKind,
        /// The credential used on this request.
        credential: Credential,
    },
}
