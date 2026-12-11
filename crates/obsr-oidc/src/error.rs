use thiserror::Error;

/// Configuration or initialization failure when constructing a verifier.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// No JWT crypto backend is available.
    #[error("no default JWT crypto provider is configured")]
    CryptoProvider,
    /// The issuer URL violates the configured transport policy.
    #[error("invalid issuer URL")]
    Issuer,
    /// No usable expected audience was configured.
    #[error("at least one nonempty audience is required")]
    Audiences,
    /// Introspection requires a nonempty identifier and secret.
    #[error("introspection requires a client identifier and secret")]
    IntrospectionCredentials,
    /// The configured CA bundle could not be read.
    #[error("failed to read OIDC CA bundle")]
    ReadCa(#[source] std::io::Error),
    /// The configured CA bundle does not contain usable PEM certificates.
    #[error("invalid or empty OIDC PEM CA bundle")]
    Ca,
    /// The HTTP client could not be created.
    #[error("failed to build OIDC HTTP client")]
    HttpClient(#[source] reqwest::Error),
}

/// Bearer verification errors with no embedded credentials or untrusted claims.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The token is not valid JWT or OAuth token data.
    #[error("malformed bearer token")]
    MalformedToken,
    /// The JWT uses a disallowed signing algorithm.
    #[error("unsupported bearer token signing algorithm")]
    UnsupportedAlgorithm,
    /// No signing key has the requested ID.
    #[error("unknown bearer token signing key")]
    UnknownKey,
    /// No unique signing key matches the header and key constraints.
    #[error("incompatible bearer token signing key")]
    IncompatibleKey,
    /// The token could not be authenticated with its signing key.
    #[error("invalid bearer token signature")]
    InvalidSignature,
    /// A required claim was missing or a claim had an invalid type or value.
    #[error("invalid bearer token claims")]
    InvalidClaims,
    /// The issuer claim did not match the exact discovered identifier.
    #[error("unexpected bearer token issuer")]
    InvalidIssuer,
    /// No audience in the token matches the configured audiences.
    #[error("unexpected bearer token audience")]
    InvalidAudience,
    /// The expiration is too far in the past.
    #[error("expired bearer token")]
    Expired,
    /// The `nbf` or `iat` claim places the token too far in the future.
    #[error("bearer token is not yet valid")]
    NotYetValid,
    /// The authorization server reported that the token is inactive.
    #[error("inactive bearer token")]
    Inactive,
    /// The token would require introspection but introspection is not configured.
    #[error("opaque bearer tokens are not supported")]
    IntrospectionDisabled,
    /// Discovery metadata does not satisfy the issuer or endpoint requirements.
    #[error("invalid identity provider metadata")]
    InvalidMetadata,
    /// The discovered issuer does not match the configured issuer.
    #[error("discovered identity provider issuer does not match configuration")]
    DiscoveryIssuerMismatch,
    /// The required identity provider service is unavailable and has no usable fallback.
    #[error("identity provider unavailable")]
    IdpUnavailable,
}

impl VerifyError {
    /// Returns an ASCII description safe to include in a Bearer challenge.
    #[must_use]
    pub const fn rfc6750_description(&self) -> &'static str {
        match self {
            Self::MalformedToken => "The access token is malformed",
            Self::UnsupportedAlgorithm => "The access token signing algorithm is not allowed",
            Self::UnknownKey | Self::IncompatibleKey => "The access token signing key is invalid",
            Self::InvalidSignature => "The access token signature is invalid",
            Self::InvalidClaims => "The access token has invalid claims",
            Self::InvalidIssuer => "The access token has an unexpected issuer",
            Self::InvalidAudience => "The access token has an unexpected audience",
            Self::Expired => "The access token expired",
            Self::NotYetValid => "The access token is not yet valid",
            Self::Inactive => "The access token is inactive",
            Self::IntrospectionDisabled => "Opaque access tokens are not supported",
            Self::InvalidMetadata | Self::DiscoveryIssuerMismatch | Self::IdpUnavailable => {
                "The identity provider is unavailable"
            }
        }
    }

    /// Reports whether the verification failure is in the issuer rather than the credential.
    #[must_use]
    pub const fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::InvalidMetadata | Self::DiscoveryIssuerMismatch | Self::IdpUnavailable
        )
    }
}
