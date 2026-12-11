use std::{fs, time::Duration};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use reqwest::{Certificate, Client, Response, header::HeaderValue, redirect::Policy};
use serde::de::DeserializeOwned;
use url::{Url, form_urlencoded};

use crate::{ConfigError, VerifierConfig, VerifyError};

const MAX_BODY: usize = 1024 * 1024;

pub(crate) enum JsonError {
    Unavailable,
    Invalid,
}

pub(crate) fn valid_url(url: &Url, allow_http: bool) -> bool {
    (url.scheme() == "https" || (allow_http && url.scheme() == "http"))
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

pub(crate) fn client(config: &VerifierConfig) -> Result<Client, ConfigError> {
    let mut builder = Client::builder()
        .tls_backend_rustls()
        .https_only(config.issuer.scheme() == "https")
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10));
    if let Some(path) = &config.ca_file {
        let data = fs::read(path).map_err(ConfigError::ReadCa)?;
        let roots = Certificate::from_pem_bundle(&data).map_err(|_| ConfigError::Ca)?;
        if roots.is_empty() {
            return Err(ConfigError::Ca);
        }
        builder = builder.tls_certs_merge(roots);
    }
    builder.build().map_err(ConfigError::HttpClient)
}

pub(crate) fn client_secret_basic(client_id: &str, client_secret: &str) -> HeaderValue {
    // OAuth encodes each credential before doing HTTP Basic encoding (RFC 6749 §2.3.1).
    let mut credentials: String = form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    credentials.push(':');
    credentials.extend(form_urlencoded::byte_serialize(client_secret.as_bytes()));
    let mut encoded = String::from("Basic ");
    BASE64_STANDARD.encode_string(credentials, &mut encoded);
    let mut auth =
        HeaderValue::from_str(&encoded).expect("Basic credentials contain visible ASCII");
    auth.set_sensitive(true);
    auth
}

pub(crate) async fn json<T: DeserializeOwned>(response: Response) -> Result<T, VerifyError> {
    if !response.status().is_success() {
        return Err(VerifyError::IdpUnavailable);
    }
    read_json(response)
        .await
        .map_err(|_| VerifyError::IdpUnavailable)
}

pub(crate) async fn read_json<T: DeserializeOwned>(mut response: Response) -> Result<T, JsonError> {
    let length = response.content_length().unwrap_or_default();
    if length > MAX_BODY as u64 {
        return Err(JsonError::Invalid);
    }
    let mut body = Vec::with_capacity(length as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| JsonError::Unavailable)? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err(JsonError::Invalid);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| JsonError::Invalid)
}
