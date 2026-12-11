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

/// The local identity and explicit privileges associated with a request.
#[derive(Clone, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "avoid boxing the token on every authenticated request"
)]
pub enum Principal {
    /// The route allowed access without credentials.
    Anonymous,
    /// An active local account associated with a verified token.
    User {
        /// Immutable local account ID.
        user_id: i64,
        /// Immutable local OBS login.
        login: Login,
        /// Explicitly assigned roles; excludes the implicit `User` role.
        global_roles: Vec<GlobalRole>,
        /// The mapping used for this request.
        kind: PrincipalKind,
        /// The verified token for this request, never a token from the identity cache.
        token: VerifiedToken,
    },
}
