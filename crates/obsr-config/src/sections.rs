//! Shared configuration sections for deployed services.

mod capability;
mod database;
pub(crate) mod key_ring;
mod log;
pub(crate) mod names;
mod oidc;
mod probes;
mod public;
mod redis;
mod service_auth;
mod source_service;
mod trigger_tokens;

pub use crate::duration::Duration;
pub use capability::{CapabilityIssuerConfig, CapabilityPublicKeyConfig};
pub use database::{DatabaseConfig, DatabaseSslMode};
pub use log::{LogConfig, LogFormat};
pub use oidc::{
    ApiOidcConfig, ClaimsConfig, DispatcherOidcConfig, GlobalRolesConfig, IntrospectionConfig,
    WebClientConfig, WebSessionConfig,
};
pub use probes::ProbesConfig;
pub use public::{DomainMode, PublicConfig};
pub use redis::RedisConfig;
pub use service_auth::{ServiceAuthConfig, TokenReviewConfig};
pub use source_service::{
    ApprovedSourceServiceStep, SourceServiceEgress, SourceServiceLimits, SourceServicePolicy,
    SourceServicePolicyError,
};
pub use trigger_tokens::{TriggerTokenKeyConfig, TriggerTokensConfig};

pub(crate) use capability::validate_capability_keys;
pub(crate) use public::{validate_base_url, validate_http_endpoint};
pub(crate) use service_auth::{
    BUILDINFO_AUDIENCE, SIGNER_AUDIENCE, SOURCE_RUNNER_AUDIENCE, STORAGE_AUDIENCE,
    default_cache_ttl, is_service_account, validate_service_accounts, validate_service_auth,
};
pub(crate) use trigger_tokens::TriggerTokenMaterials;

fn has_password_parameter(url: &url::Url) -> bool {
    url.query_pairs().any(|(key, _)| {
        ["password", "passwd", "pass", "sslpassword"]
            .into_iter()
            .any(|name| key.eq_ignore_ascii_case(name))
    })
}
