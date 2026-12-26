use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{Duration, names, validate_base_url};
use crate::ValidationIssues;

pub(crate) const STORAGE_AUDIENCE: &str = "obsr-storage";
pub(crate) const SOURCE_RUNNER_AUDIENCE: &str = "obsr.source.service.v1";
pub(crate) const SIGNER_AUDIENCE: &str = "obsr-signer";
pub(crate) const BUILDINFO_AUDIENCE: &str = "obsr-buildinfo";
const MAX_CACHE_TTL: Duration = Duration::from_secs(10 * 60);

/// Kubernetes identity verification settings for internal service requests.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ServiceAuthConfig {
    /// Audience expected in caller tokens.
    #[serde(default = "default_audience")]
    #[schemars(length(min = 1))]
    pub audience: String,
    /// Allowed identities in `system:serviceaccount:<namespace>:<name>` form.
    #[schemars(length(min = 1))]
    pub allowed_service_accounts: Vec<String>,
    /// Kubernetes TokenReview endpoint and credentials.
    #[serde(default)]
    pub token_review: TokenReviewConfig,
    /// How long to cache a token review, up to 10m; 0s disables caching.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: Duration,
}

impl ServiceAuthConfig {
    pub(crate) fn validate(&self, base: &str, issues: &mut ValidationIssues) {
        validate_service_auth(
            base,
            &self.audience,
            &self.allowed_service_accounts,
            &self.token_review,
            self.cache_ttl,
            issues,
        );
    }
}

pub(crate) fn validate_service_auth(
    base: &str,
    audience: &str,
    accounts: &[String],
    token_review: &TokenReviewConfig,
    cache_ttl: Duration,
    issues: &mut ValidationIssues,
) {
    if audience.is_empty() {
        issues.add(format!("{base}.audience"), "must not be empty");
    }
    let path = format!("{base}.allowed_service_accounts");
    if accounts.is_empty() {
        issues.add(path, "must contain at least one service account");
    } else {
        validate_service_accounts(&path, accounts, issues);
    }
    token_review.validate(&format!("{base}.token_review"), issues);
    if cache_ttl > MAX_CACHE_TTL {
        issues.add(format!("{base}.cache_ttl"), "must be at most 10m");
    }
}

pub(crate) fn validate_service_accounts(
    base: &str,
    accounts: &[String],
    issues: &mut ValidationIssues,
) {
    for (index, account) in accounts.iter().enumerate() {
        if !is_service_account(account) {
            issues.add(
                format!("{base}[{index}]"),
                "must be system:serviceaccount:<namespace>:<name> with a DNS label namespace and DNS subdomain name",
            );
        }
    }
}

/// Endpoint and mounted files used to call the Kubernetes TokenReview API.
#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct TokenReviewConfig {
    /// HTTPS base URL of the Kubernetes API server.
    pub api_server: Url,
    /// CA certificate file used to verify the API server.
    pub ca_file: PathBuf,
    /// Mounted service account token file for submitting TokenReviews.
    pub token_file: PathBuf,
}

impl Default for TokenReviewConfig {
    fn default() -> Self {
        Self {
            api_server: Url::parse("https://kubernetes.default.svc/")
                .expect("the in-cluster Kubernetes API URL is valid"),
            ca_file: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into(),
            token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
        }
    }
}

impl TokenReviewConfig {
    fn validate(&self, base: &str, issues: &mut ValidationIssues) {
        validate_base_url(
            &self.api_server,
            &format!("{base}.api_server"),
            true,
            issues,
        );
        for (field, file) in [("ca_file", &self.ca_file), ("token_file", &self.token_file)] {
            if file.as_os_str().is_empty() {
                issues.add(format!("{base}.{field}"), "must not be empty");
            }
        }
    }
}

pub(crate) fn is_service_account(account: &str) -> bool {
    account
        .strip_prefix("system:serviceaccount:")
        .and_then(|identity| identity.split_once(':'))
        .is_some_and(|(namespace, name)| {
            names::is_dns_label(namespace) && names::is_dns_subdomain(name)
        })
}

fn default_audience() -> String {
    STORAGE_AUDIENCE.to_owned()
}

pub(crate) const fn default_cache_ttl() -> Duration {
    Duration::from_secs(5 * 60)
}
