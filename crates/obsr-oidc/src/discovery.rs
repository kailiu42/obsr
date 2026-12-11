use reqwest::{Client, StatusCode};
use serde::Deserialize;
use url::Url;

use crate::{VerifyError, http};

const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";
const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub(crate) issuer: String,
    pub(crate) jwks_uri: Option<Url>,
    pub(crate) introspection_endpoint: Option<Url>,
}

pub(crate) async fn fetch(
    client: &Client,
    issuer: &Url,
    introspection: bool,
) -> Result<Metadata, VerifyError> {
    let path = issuer.path().strip_suffix('/').unwrap_or(issuer.path());
    let mut url = issuer.clone();
    url.set_path(&format!("{path}{OPENID_CONFIGURATION}"));
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|_| VerifyError::IdpUnavailable)?;
    if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
        url.set_path(&format!("{AUTHORIZATION_SERVER}{path}"));
        response = client
            .get(url)
            .send()
            .await
            .map_err(|_| VerifyError::IdpUnavailable)?;
    }
    let metadata: Metadata = http::json(response).await?;
    let configured = issuer.as_str();
    let discovered = metadata.issuer.as_str();
    if configured != discovered
        && configured.strip_suffix('/') != Some(discovered)
        && discovered.strip_suffix('/') != Some(configured)
    {
        return Err(VerifyError::DiscoveryIssuerMismatch);
    }
    if (introspection && metadata.introspection_endpoint.is_none())
        || (!introspection && metadata.jwks_uri.is_none())
        || [&metadata.jwks_uri, &metadata.introspection_endpoint]
            .into_iter()
            .flatten()
            .any(|url| !http::valid_url(url, issuer.scheme() == "http"))
    {
        return Err(VerifyError::InvalidMetadata);
    }
    Ok(metadata)
}
