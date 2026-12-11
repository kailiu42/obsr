use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::Duration;
use crate::{Secret, Validate, ValidationIssues};

const MAX_CACHE_TTL: Duration = Duration::from_secs(3600);
const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

fn cache_ttl() -> Duration {
    Duration::from_secs(60)
}

/// Settings for the RFC 7662 token introspection fallback.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct IntrospectionConfig {
    /// Introspection client identifier at the identity provider.
    pub client_id: String,
    /// Introspection client secret.
    #[serde(rename = "client_secret_file", alias = "client_secret")]
    pub client_secret: Secret,
    /// Maximum lifetime of a positive result, also bounded by the token's `exp`.
    #[serde(default = "cache_ttl")]
    pub cache_ttl: Duration,
}

/// Confidential client used by the Web UI backend.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct WebClientConfig {
    /// Web client identifier at the identity provider.
    pub client_id: String,
    /// Web client secret.
    #[serde(rename = "client_secret_file", alias = "client_secret")]
    pub client_secret: Secret,
    /// OAuth scopes requested by the web client.
    pub scopes: Vec<String>,
    /// Optional whitespace-separated session encryption keys; there is no default key.
    ///
    /// Use standard or URL-safe base64, with or without padding. The first key
    /// encrypts new sessions, and the remaining keys allow decryption during
    /// rotation. Key content is validated by the API, not the config loader:
    /// supply at most four keys, each decoding to exactly 32 bytes.
    #[serde(rename = "session_keys_file", alias = "session_keys")]
    pub session_keys: Option<Secret>,
    /// Browser session and login time limits.
    #[serde(default)]
    pub session: WebSessionConfig,
}

/// Time limits for browser sessions and pending OIDC logins.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct WebSessionConfig {
    /// Maximum inactivity before a session expires (default `8h`, range `5m`–`7d`).
    pub idle_timeout: Duration,
    /// Absolute session lifetime (default `24h`, range `1h`–`30d`, at least `idle_timeout`).
    pub max_lifetime: Duration,
    /// Maximum time to complete a login (default `10m`, range `1m`–`1h`).
    pub login_timeout: Duration,
}

impl Default for WebSessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(8 * HOUR),
            max_lifetime: Duration::from_secs(DAY),
            login_timeout: Duration::from_secs(10 * MINUTE),
        }
    }
}

impl WebSessionConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if !(Duration::from_secs(5 * MINUTE)..=Duration::from_secs(7 * DAY))
            .contains(&self.idle_timeout)
        {
            issues.add(
                "oidc.web_client.session.idle_timeout",
                "must be between 5m and 7d",
            );
        }
        if !(Duration::from_secs(HOUR)..=Duration::from_secs(30 * DAY)).contains(&self.max_lifetime)
        {
            issues.add(
                "oidc.web_client.session.max_lifetime",
                "must be between 1h and 30d",
            );
        }
        if self.max_lifetime < self.idle_timeout {
            issues.add(
                "oidc.web_client.session.max_lifetime",
                "must not be shorter than idle_timeout",
            );
        }
        if !(Duration::from_secs(MINUTE)..=Duration::from_secs(HOUR)).contains(&self.login_timeout)
        {
            issues.add(
                "oidc.web_client.session.login_timeout",
                "must be between 1m and 1h",
            );
        }
    }
}

/// Claims used to map an identity provider's user to an OBSR account.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ClaimsConfig {
    /// Claim containing the OBSR login name.
    pub login: String,
    /// Claim containing identity provider groups.
    pub groups: String,
}

impl Default for ClaimsConfig {
    fn default() -> Self {
        Self {
            login: "preferred_username".to_owned(),
            groups: "groups".to_owned(),
        }
    }
}

/// Identity provider groups that grant each global OBSR role.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct GlobalRolesConfig {
    /// Groups granted the Admin role.
    pub admin: Vec<String>,
    /// Groups granted the Staff role.
    pub staff: Vec<String>,
    /// Groups granted the Moderator role.
    pub moderator: Vec<String>,
}

/// Identity provider settings for the API and Web UI backend.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiOidcConfig {
    /// Token issuer URL.
    pub issuer: Url,
    /// Allow an HTTP issuer in a development environment.
    #[serde(default)]
    pub insecure_allow_http_issuer: bool,
    /// Accepted token audiences.
    #[schemars(length(min = 1))]
    pub audiences: Vec<String>,
    /// Tolerance for clock differences when verifying tokens.
    pub clock_skew: Duration,
    /// Lifetime of cached JSON Web Key Sets.
    pub jwks_cache_ttl: Duration,
    /// Lifetime of cached identities, including suspension, groups, and global roles.
    #[serde(default = "cache_ttl")]
    pub identity_cache_ttl: Duration,
    /// PEM CA file to trust for identity provider HTTPS in addition to system roots.
    pub ca_file: Option<PathBuf>,
    /// Optional fallback for opaque tokens.
    pub introspection: Option<IntrospectionConfig>,
    /// Identity provider claims used for logins and groups.
    #[serde(default)]
    pub claims: ClaimsConfig,
    /// Identity provider group mappings for global roles.
    #[serde(default)]
    pub global_roles: GlobalRolesConfig,
    /// OBSR logins keyed by OAuth client identifier.
    #[serde(default)]
    pub client_logins: BTreeMap<String, String>,
    /// Optional confidential client for the Web UI backend.
    pub web_client: Option<WebClientConfig>,
}

impl Validate for ApiOidcConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        validate_resource_server(
            &self.issuer,
            self.insecure_allow_http_issuer,
            &self.audiences,
            self.ca_file.as_deref(),
            self.introspection.as_ref(),
            issues,
        );
        if !(Duration::from_secs(1)..=MAX_CACHE_TTL).contains(&self.identity_cache_ttl) {
            issues.add("oidc.identity_cache_ttl", "must be between 1s and 1h");
        }
        if let Some(web_client) = &self.web_client {
            if !web_client.scopes.iter().any(|scope| scope == "openid") {
                issues.add("oidc.web_client.scopes", "must include openid");
            }
            if self.client_logins.contains_key(&web_client.client_id) {
                issues.add(
                    "oidc.web_client.client_id",
                    "must not be a key of oidc.client_logins",
                );
            }
            web_client.session.validate(issues);
        }
    }
}

/// Identity provider settings for authenticating dispatcher clients.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DispatcherOidcConfig {
    /// Token issuer URL.
    pub issuer: Url,
    /// Allow an HTTP issuer in a development environment.
    #[serde(default)]
    pub insecure_allow_http_issuer: bool,
    /// Accepted token audiences.
    #[schemars(length(min = 1))]
    pub audiences: Vec<String>,
    /// Tolerance for clock differences when verifying tokens.
    pub clock_skew: Duration,
    /// Lifetime of cached JSON Web Key Sets.
    pub jwks_cache_ttl: Duration,
    /// PEM CA file to trust for identity provider HTTPS in addition to system roots.
    pub ca_file: Option<PathBuf>,
    /// Optional fallback for opaque tokens.
    pub introspection: Option<IntrospectionConfig>,
    /// Role required of worker tokens.
    #[serde(default = "worker_role")]
    pub worker_role: String,
    /// Claim from which to extract worker roles.
    pub roles_claim: String,
}

impl Validate for DispatcherOidcConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        validate_resource_server(
            &self.issuer,
            self.insecure_allow_http_issuer,
            &self.audiences,
            self.ca_file.as_deref(),
            self.introspection.as_ref(),
            issues,
        );
    }
}

fn worker_role() -> String {
    "obsr-worker".to_owned()
}

fn validate_resource_server(
    issuer: &Url,
    insecure_allow_http_issuer: bool,
    audiences: &[String],
    ca_file: Option<&Path>,
    introspection: Option<&IntrospectionConfig>,
    issues: &mut ValidationIssues,
) {
    if !super::public::is_http_endpoint(issuer) {
        issues.add("oidc.issuer", "must be an HTTP(S) URL with a host");
    } else if issuer.scheme() == "http" && !insecure_allow_http_issuer {
        issues.add(
            "oidc.issuer",
            "must use HTTPS unless insecure_allow_http_issuer is true",
        );
    }
    if super::public::has_userinfo(issuer)
        || issuer.query().is_some()
        || issuer.fragment().is_some()
    {
        issues.add(
            "oidc.issuer",
            "must not contain credentials, a query, or a fragment",
        );
    }
    if audiences.is_empty() {
        issues.add("oidc.audiences", "must contain at least one audience");
    }
    if ca_file.is_some_and(|path| path.as_os_str().is_empty()) {
        issues.add("oidc.ca_file", "must not be empty");
    }
    if introspection.is_some_and(|config| {
        config.cache_ttl.as_std().is_zero() || config.cache_ttl > MAX_CACHE_TTL
    }) {
        issues.add(
            "oidc.introspection.cache_ttl",
            "must be greater than 0 and at most 1h",
        );
    }
}
