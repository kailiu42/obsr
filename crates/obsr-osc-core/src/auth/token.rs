use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::{AuthError, Login, discovery::Metadata};

const VERSION: u32 = 1;
const REFRESH_MARGIN_SECONDS: u64 = 60;

#[derive(Deserialize)]
pub(super) struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
    pub scope: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct TokenSet {
    version: u32,
    pub apiurl: Url,
    pub issuer: Url,
    pub client_id: String,
    pub scope: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<u64>,
    pub token_endpoint: Url,
    pub revocation_endpoint: Option<Url>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("version", &self.version)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl TokenSet {
    pub fn new(
        host: &crate::config::Host,
        issuer: Url,
        metadata: Metadata,
        scope: String,
        response: TokenResponse,
    ) -> Result<Self, AuthError> {
        let mut set = Self {
            version: VERSION,
            apiurl: host.apiurl.clone(),
            issuer,
            client_id: host.client_id.clone(),
            scope,
            access_token: String::new(),
            refresh_token: None,
            expires_at: None,
            token_endpoint: metadata.token_endpoint,
            revocation_endpoint: metadata.revocation_endpoint,
        };
        set.update(response)?;
        Ok(set)
    }

    pub fn update(&mut self, response: TokenResponse) -> Result<(), AuthError> {
        if !response.token_type.eq_ignore_ascii_case("bearer")
            || !valid_access_token(&response.access_token)
            || response.refresh_token.as_deref() == Some("")
        {
            return Err(AuthError::InvalidResponse("token exchange"));
        }
        self.access_token = response.access_token;
        self.expires_at = response
            .expires_in
            .map(|seconds| now().saturating_add(seconds));
        if response.refresh_token.is_some() {
            self.refresh_token = response.refresh_token;
        }
        if let Some(scope) = response.scope {
            self.scope = scope;
        }
        Ok(())
    }

    pub fn is_compatible(&self, host: &crate::config::Host) -> bool {
        self.version == VERSION
            && self.apiurl == host.apiurl
            && self.client_id == host.client_id
            && host
                .issuer
                .as_ref()
                .is_none_or(|issuer| issuer == &self.issuer)
    }

    pub fn usable(&self, rejected: Option<&str>) -> bool {
        Some(self.access_token.as_str()) != rejected
            && self.expires_at.is_none_or(|expiration| expiration > now())
    }

    pub fn should_refresh(&self, rejected: Option<&str>) -> bool {
        self.refresh_token.is_some()
            && (Some(self.access_token.as_str()) == rejected || self.near_expiry())
    }

    pub fn near_expiry(&self) -> bool {
        self.expires_at
            .is_some_and(|expiration| expiration <= now().saturating_add(REFRESH_MARGIN_SECONDS))
    }

    pub fn login(&self) -> Login {
        Login {
            issuer: self.issuer.clone(),
            expires_at: self.expires_at,
        }
    }
}

pub(super) fn valid_access_token(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    !unpadded.is_empty()
        && unpadded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn claim(token: &str, name: &str) -> Option<String> {
    let (header, remainder) = token.split_once('.')?;
    let (payload, signature) = remainder.split_once('.')?;
    if header.is_empty() || signature.contains('.') {
        return None;
    }
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: Value = serde_json::from_slice(&payload).ok()?;
    let claim = claims.get(name)?.as_str()?;
    (!claim.is_empty() && !claim.chars().any(char::is_control)).then(|| claim.to_owned())
}
