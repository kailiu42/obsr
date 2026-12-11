use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{Validate, ValidationIssues};

/// Whether the public API and Web UI use separate domains.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DomainMode {
    /// Serve the API and Web UI under distinct hostnames.
    #[default]
    Split,
    /// Serve the API and Web UI at the same base URL.
    Single,
}

/// Public addresses for the OBSR API and Web UI.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PublicConfig {
    /// Public domain arrangement.
    #[serde(default)]
    pub domain_mode: DomainMode,
    /// Public base URL for the API.
    pub api_url: Url,
    /// Public base URL for the Web UI, set only in split mode.
    pub ui_url: Option<Url>,
}

impl Validate for PublicConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        validate_http_endpoint(&self.api_url, "public.api_url", issues);
        match (self.domain_mode, &self.ui_url) {
            (DomainMode::Split, Some(ui_url)) => {
                validate_http_endpoint(ui_url, "public.ui_url", issues);
                if let (Some(api), Some(ui)) = (self.api_url.host_str(), ui_url.host_str())
                    && api.trim_end_matches('.') == ui.trim_end_matches('.')
                {
                    issues.add("public.ui_url", "must use a different host from api_url");
                }
            }
            (DomainMode::Split, None) => {
                issues.add("public.ui_url", "is required in split domain mode");
            }
            (DomainMode::Single, Some(_)) => {
                issues.add("public.ui_url", "must be omitted in single domain mode");
            }
            (DomainMode::Single, None) => {}
        }
    }
}

pub(crate) fn validate_http_endpoint(url: &Url, path: &str, issues: &mut ValidationIssues) {
    if !is_http_endpoint(url) {
        issues.add(path, "must be an HTTP(S) URL with a host");
    }
    if has_userinfo(url)
        || super::has_password_parameter(url)
        || url.query_pairs().any(|(key, _)| {
            ["access_token", "client_secret", "token", "api_key"]
                .into_iter()
                .any(|name| key.eq_ignore_ascii_case(name))
        })
    {
        issues.add(path, "must not contain credentials");
    }
}

pub(crate) fn validate_base_url(
    url: &Url,
    path: &str,
    https_only: bool,
    issues: &mut ValidationIssues,
) {
    if https_only {
        if url.scheme() != "https" || !url.has_host() {
            issues.add(path, "must be an HTTPS URL with a host");
        }
    } else if !is_http_endpoint(url) {
        issues.add(path, "must be an HTTP(S) URL with a host");
    }
    if !url.path().ends_with('/') {
        issues.add(path, "path must end with /");
    }
    if has_userinfo(url) || url.query().is_some() || url.fragment().is_some() {
        issues.add(path, "must not contain credentials, a query, or a fragment");
    }
}

pub(super) fn is_http_endpoint(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

pub(super) fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}
