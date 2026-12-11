use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::Duration;
use crate::{Secret, Validate, ValidationIssues};

const MAX_CACHE_TTL: Duration = Duration::from_secs(3600);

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
