use reqwest::StatusCode;
use serde::Deserialize;
use url::{Host, Url};

use super::{AuthError, Authenticator, challenge::Challenge};

const PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";
const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";
const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";

#[derive(Deserialize)]
struct ResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct Metadata {
    pub issuer: String,
    pub token_endpoint: Url,
    pub device_authorization_endpoint: Option<Url>,
    pub revocation_endpoint: Option<Url>,
    pub scopes_supported: Option<Vec<String>>,
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

impl Authenticator {
    pub(super) async fn discover(
        &self,
        challenge: &Challenge,
    ) -> Result<(Url, Metadata), AuthError> {
        let (issuer, identifier) = if let Some(issuer) = &self.host.issuer {
            (issuer.clone(), None)
        } else {
            let metadata_url = match &challenge.resource_metadata {
                Some(url) => Url::parse(url).map_err(|_| AuthError::InvalidChallenge)?,
                None => {
                    let resource = &self.host.apiurl;
                    let path = if resource.path() == "/" {
                        ""
                    } else {
                        resource.path()
                    };
                    with_path(resource, PROTECTED_RESOURCE, path)
                }
            };
            let resource: ResourceMetadata = self.get(&metadata_url, "resource discovery").await?;
            if !matches_url(&resource.resource, &self.host.apiurl) {
                return Err(AuthError::ResourceMismatch);
            }
            let identifier = resource
                .authorization_servers
                .into_iter()
                .next()
                .ok_or(AuthError::NoIssuer)?;
            let issuer = Url::parse(&identifier).map_err(|_| AuthError::InvalidIssuer)?;
            (issuer, Some(identifier))
        };

        let allow_http = self.host.allow_http;
        validate_issuer(&issuer, allow_http)?;
        let issuer_path = issuer.path().strip_suffix('/').unwrap_or(issuer.path());
        let oidc_url = with_path(&issuer, issuer_path, OPENID_CONFIGURATION);
        let metadata: Metadata = match self.get(&oidc_url, "issuer discovery").await {
            Err(AuthError::HttpStatus {
                status: StatusCode::NOT_FOUND | StatusCode::GONE,
                ..
            }) => {
                let oauth_url = with_path(&issuer, AUTHORIZATION_SERVER, issuer_path);
                self.get(&oauth_url, "issuer discovery").await?
            }
            result => result?,
        };
        if !identifier.as_ref().map_or_else(
            || matches_url(&metadata.issuer, &issuer),
            |id| id == &metadata.issuer,
        ) {
            return Err(AuthError::IssuerMismatch);
        }
        validate_url(&metadata.token_endpoint, allow_http)?;
        for url in [
            &metadata.device_authorization_endpoint,
            &metadata.revocation_endpoint,
        ]
        .into_iter()
        .flatten()
        {
            validate_url(url, allow_http)?;
        }
        Ok((issuer, metadata))
    }
}

fn matches_url(identifier: &str, url: &Url) -> bool {
    identifier == url.as_str()
        // Url represents an empty HTTP path as "/", even when the identifier did not.
        || (url.path() == "/" && url.query().is_none() && url.fragment().is_none()
            && url.as_str().strip_suffix('/') == Some(identifier))
}

fn with_path(url: &Url, prefix: &str, suffix: &str) -> Url {
    let mut result = url.clone();
    result.set_path(&format!("{prefix}{suffix}"));
    result
}

pub(super) fn validate_issuer(url: &Url, allow_http: bool) -> Result<(), AuthError> {
    validate_url(url, allow_http)?;
    if url.query().is_some() {
        return Err(AuthError::InvalidIssuer);
    }
    Ok(())
}

pub(super) fn validate_url(url: &Url, allow_http: bool) -> Result<(), AuthError> {
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(host)) => host == "localhost",
        None => false,
    };
    if (url.scheme() == "https" || (allow_http && url.scheme() == "http" && loopback))
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
    {
        Ok(())
    } else {
        Err(AuthError::UnsafeUrl)
    }
}
