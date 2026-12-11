use std::{io, time::Duration};

use reqwest::{RequestBuilder, Response, StatusCode, header::ACCEPT};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::{Instant, timeout_at};
use url::{Url, form_urlencoded};

use super::{
    AuthError, Authenticator, DeviceFlowUi,
    discovery::{Metadata, validate_url},
    token::{TokenResponse, TokenSet},
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_JSON_BYTES: usize = 1024 * 1024;
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEFAULT_POLL_INTERVAL: u64 = 5;
const SLOW_DOWN_SECONDS: u64 = 5;

#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri: Url,
    verification_uri_complete: Option<Url>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: String,
}

impl Authenticator {
    pub(super) async fn get<T: DeserializeOwned>(
        &self,
        url: &Url,
        operation: &'static str,
    ) -> Result<T, AuthError> {
        let response = self
            .send(self.http.get(url.clone()), url, operation)
            .await?;
        if response.status() != StatusCode::OK {
            return Err(AuthError::HttpStatus {
                operation,
                status: response.status(),
            });
        }
        json(response, operation).await
    }

    async fn send(
        &self,
        request: RequestBuilder,
        url: &Url,
        operation: &'static str,
    ) -> Result<Response, AuthError> {
        validate_url(url, self.host.allow_http)?;
        let response = request
            .header(ACCEPT, "application/json")
            .timeout(HTTP_TIMEOUT)
            .send()
            .await
            .map_err(|err| network_error(&err, operation))?;
        if response.status().is_redirection() || response.url() != url {
            return Err(AuthError::Redirect(operation));
        }
        Ok(response)
    }

    async fn exchange<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
        url: &Url,
        operation: &'static str,
    ) -> Result<T, AuthError> {
        let response = self.send(request, url, operation).await?;
        let status = response.status();
        if status.is_success() {
            json(response, operation).await
        } else if status.is_client_error() {
            match json::<OAuthErrorResponse>(response, operation).await {
                Ok(error) => Err(oauth_error(&error.error)),
                Err(AuthError::InvalidResponse(_)) => {
                    Err(AuthError::HttpStatus { operation, status })
                }
                Err(error) => Err(error),
            }
        } else {
            Err(AuthError::HttpStatus { operation, status })
        }
    }

    fn scope(&self, metadata: &Metadata) -> String {
        let mut result = String::new();
        for scope in &self.host.scopes {
            if !self.host.default_scopes
                || metadata
                    .scopes_supported
                    .as_ref()
                    .is_none_or(|supported| supported.contains(scope))
            {
                if !result.is_empty() {
                    result.push(' ');
                }
                result.push_str(scope);
            }
        }
        result
    }

    fn fallback_scope(&self, scope: &mut String) -> bool {
        if !self.host.default_scopes || scope == "openid" {
            return false;
        }
        tracing::warn!("identity provider rejected default scopes; retrying with openid");
        scope.clear();
        scope.push_str("openid");
        true
    }

    pub(super) async fn device(
        &self,
        issuer: Url,
        metadata: Metadata,
        ui: &(dyn DeviceFlowUi + Sync),
    ) -> Result<TokenSet, AuthError> {
        let url = metadata
            .device_authorization_endpoint
            .as_ref()
            .ok_or(AuthError::NoDeviceEndpoint)?;
        let mut scope = self.scope(&metadata);
        let token_response = match self
            .device_attempt(url, &metadata.token_endpoint, &scope, ui)
            .await
        {
            Err(AuthError::InvalidScope) if self.fallback_scope(&mut scope) => {
                self.device_attempt(url, &metadata.token_endpoint, &scope, ui)
                    .await?
            }
            result => result?,
        };
        TokenSet::new(&self.host, issuer, metadata, scope, token_response)
    }

    async fn device_attempt(
        &self,
        url: &Url,
        token_endpoint: &Url,
        scope: &str,
        ui: &(dyn DeviceFlowUi + Sync),
    ) -> Result<TokenResponse, AuthError> {
        let mut form = vec![("client_id", self.host.client_id.as_str())];
        add_scope(&mut form, scope);
        let device: DeviceCode = self
            .exchange(
                self.http.post(url.clone()).form(&form),
                url,
                "device authorization",
            )
            .await?;
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(device.expires_in))
            .ok_or(AuthError::InvalidResponse("device authorization"))?;
        validate_url(&device.verification_uri, self.host.allow_http)?;
        if let Some(complete) = &device.verification_uri_complete {
            validate_url(complete, self.host.allow_http)?;
        }
        if device.device_code.is_empty()
            || device.user_code.is_empty()
            || device.user_code.chars().any(char::is_control)
        {
            return Err(AuthError::InvalidResponse("device authorization"));
        }
        if Instant::now() >= deadline {
            return Err(AuthError::DeviceExpired);
        }
        ui.show(
            &device.verification_uri,
            &device.user_code,
            device.verification_uri_complete.as_ref(),
        )
        .map_err(|error| AuthError::DeviceUi(io::Error::from(error.kind())))?;

        let mut interval =
            Duration::from_secs(device.interval.unwrap_or(DEFAULT_POLL_INTERVAL).max(1));
        let form = [
            ("grant_type", DEVICE_GRANT),
            ("device_code", device.device_code.as_str()),
            ("client_id", self.host.client_id.as_str()),
        ];
        loop {
            if deadline.saturating_duration_since(Instant::now()) <= interval {
                // A token request cannot start after the device code expires.
                self.sleep_device(deadline.saturating_duration_since(Instant::now()))
                    .await;
                return Err(AuthError::DeviceExpired);
            }
            self.sleep_device(interval).await;
            if Instant::now() >= deadline {
                return Err(AuthError::DeviceExpired);
            }
            let request = self.http.post(token_endpoint.clone()).form(&form);
            match timeout_at(
                deadline,
                self.exchange(request, token_endpoint, "device token exchange"),
            )
            .await
            .map_err(|_| AuthError::DeviceExpired)?
            {
                Err(AuthError::AuthorizationPending) => {}
                Err(AuthError::SlowDown) => {
                    interval = interval.saturating_add(Duration::from_secs(SLOW_DOWN_SECONDS));
                }
                Err(AuthError::NetworkTimeout(_)) => {
                    interval = interval.saturating_mul(2);
                }
                result => return result,
            }
        }
    }

    async fn sleep_device(&self, duration: Duration) {
        #[cfg(test)]
        if let Some(sleep) = &self.test_sleep {
            sleep(duration);
            return;
        }
        tokio::time::sleep(duration).await;
    }

    pub(super) async fn refresh(
        &self,
        token: &TokenSet,
        refresh_token: &str,
    ) -> Result<TokenResponse, AuthError> {
        let url = &token.token_endpoint;
        let request = self.http.post(url.clone()).form(&[
            ("grant_type", "refresh_token"),
            ("client_id", token.client_id.as_str()),
            ("refresh_token", refresh_token),
        ]);
        self.exchange(request, url, "token refresh").await
    }

    pub(super) async fn client_credentials(
        &self,
        issuer: Url,
        metadata: Metadata,
        secret: &str,
    ) -> Result<TokenSet, AuthError> {
        let mut scope = self.scope(&metadata);
        let response = match self
            .client_credentials_attempt(&metadata, &scope, secret)
            .await
        {
            Err(AuthError::InvalidScope) if self.fallback_scope(&mut scope) => {
                self.client_credentials_attempt(&metadata, &scope, secret)
                    .await?
            }
            result => result?,
        };
        TokenSet::new(&self.host, issuer, metadata, scope, response)
    }

    async fn client_credentials_attempt(
        &self,
        metadata: &Metadata,
        scope: &str,
        secret: &str,
    ) -> Result<TokenResponse, AuthError> {
        let url = &metadata.token_endpoint;
        let mut request = self.http.post(url.clone());
        let mut form = vec![("grant_type", "client_credentials")];
        add_scope(&mut form, scope);
        let methods = metadata.token_endpoint_auth_methods_supported.as_deref();
        let supports =
            |name: &str| methods.is_some_and(|methods| methods.iter().any(|method| method == name));
        let client_id = self.host.client_id.as_str();
        if methods.is_none() || supports("client_secret_basic") {
            let encode =
                |value: &str| form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(client_id), Some(encode(secret)));
        } else if supports("client_secret_post") {
            form.extend([("client_id", client_id), ("client_secret", secret)]);
        } else {
            return Err(AuthError::UnsupportedClientAuthentication);
        }
        let mut response: TokenResponse = self
            .exchange(request.form(&form), url, "client credentials exchange")
            .await?;
        // Client credentials are renewed by re-authenticating, never by refreshing.
        response.refresh_token = None;
        Ok(response)
    }

    pub(super) async fn revoke(
        &self,
        url: &Url,
        client_id: &str,
        refresh: &str,
    ) -> Result<(), AuthError> {
        let request = self.http.post(url.clone()).form(&[
            ("token", refresh),
            ("token_type_hint", "refresh_token"),
            ("client_id", client_id),
        ]);
        let response = self.send(request, url, "token revocation").await?;
        if !response.status().is_success() {
            return Err(AuthError::HttpStatus {
                operation: "token revocation",
                status: response.status(),
            });
        }
        Ok(())
    }
}

fn network_error(error: &reqwest::Error, operation: &'static str) -> AuthError {
    if error.is_timeout() {
        AuthError::NetworkTimeout(operation)
    } else {
        AuthError::Network(operation)
    }
}

async fn json<T: DeserializeOwned>(
    mut response: Response,
    operation: &'static str,
) -> Result<T, AuthError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| network_error(&err, operation))?
    {
        if chunk.len() > MAX_JSON_BYTES - body.len() {
            return Err(AuthError::InvalidResponse(operation));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| AuthError::InvalidResponse(operation))
}

fn add_scope<'value>(form: &mut Vec<(&'static str, &'value str)>, scope: &'value str) {
    if !scope.is_empty() {
        form.push(("scope", scope));
    }
}

fn oauth_error(error: &str) -> AuthError {
    match error {
        "invalid_grant" => AuthError::InvalidGrant,
        "invalid_scope" => AuthError::InvalidScope,
        "authorization_pending" => AuthError::AuthorizationPending,
        "slow_down" => AuthError::SlowDown,
        "access_denied" => AuthError::AccessDenied,
        "expired_token" => AuthError::DeviceExpired,
        "invalid_client" => AuthError::InvalidClient,
        _ => AuthError::OAuthRejected,
    }
}
