//! Shared configuration sections for deployed services.

mod database;
mod log;
mod oidc;
mod probes;
mod public;
mod redis;

pub use crate::duration::Duration;
pub use database::{DatabaseConfig, DatabaseSslMode};
pub use log::{LogConfig, LogFormat};
pub use oidc::{
    ApiOidcConfig, ClaimsConfig, DispatcherOidcConfig, GlobalRolesConfig, IntrospectionConfig,
    WebClientConfig,
};
pub use probes::ProbesConfig;
pub use public::{DomainMode, PublicConfig};
pub use redis::RedisConfig;

pub(crate) use public::validate_http_endpoint;

fn has_password_parameter(url: &url::Url) -> bool {
    url.query_pairs().any(|(key, _)| {
        ["password", "passwd", "pass", "sslpassword"]
            .into_iter()
            .any(|name| key.eq_ignore_ascii_case(name))
    })
}
