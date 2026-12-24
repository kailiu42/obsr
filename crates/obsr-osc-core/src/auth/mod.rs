//! OAuth authorization and secure token storage for an OBS API host.

mod challenge;
mod discovery;
mod env;
mod oauth;
mod store;
mod token;

#[cfg(test)]
mod tests;

use std::{fmt, io, path::PathBuf};

use reqwest::{Client, StatusCode, header::HeaderMap};
use thiserror::Error;
use tokio::sync::Mutex;
use url::Url;

use crate::config::Host;
#[cfg(target_os = "linux")]
use crate::config::TokenMode;

use self::{
    challenge::Challenge,
    discovery::{validate_issuer, validate_url},
    env::{EnvCredential, ci_env},
    store::Store,
    token::TokenSet,
};

/// Authentication failures, without credentials or server-controlled error text.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// No token could be acquired without user interaction.
    #[error("authentication required; run osc login or set OSC_ACCESS_TOKEN")]
    LoginRequired,
    /// The resource requires privileges not available to the current credentials.
    #[error("the access token has insufficient scope")]
    InsufficientScope,
    /// A supplied access token bypasses the login flow.
    #[error("OSC_ACCESS_TOKEN supplies authentication; unset it to run osc login")]
    ExternalToken,
    /// An environment credential cannot be used as supplied.
    #[error("{0} is not a valid credential; correct or unset it")]
    InvalidEnvironmentCredential(&'static str),
    /// A challenge has ambiguous or malformed parameters.
    #[error("invalid authentication challenge")]
    InvalidChallenge,
    /// The protected resource returned another identifier.
    #[error("protected resource identifier does not match the API URL")]
    ResourceMismatch,
    /// The protected resource does not advertise an authorization server.
    #[error("no authorization server advertised by the protected resource")]
    NoIssuer,
    /// An issuer identifier is malformed.
    #[error("invalid authorization server issuer")]
    InvalidIssuer,
    /// Discovery did not return metadata for the requested issuer.
    #[error("authorization server issuer does not match discovery metadata")]
    IssuerMismatch,
    /// An OAuth URL is not safe to request.
    #[error("OAuth URLs must use HTTPS and must not contain credentials or fragments")]
    UnsafeUrl,
    /// OAuth requests may not redirect.
    #[error("{0} returned an unexpected redirect")]
    Redirect(&'static str),
    /// Transport failed before the operation completed.
    #[error("{0} request failed")]
    Network(&'static str),
    /// Transport took longer than allowed.
    #[error("{0} request timed out")]
    NetworkTimeout(&'static str),
    /// The server returned an unsuccessful HTTP status.
    #[error("{operation} returned {status}")]
    HttpStatus {
        /// The OAuth operation that failed.
        operation: &'static str,
        /// The response's status.
        status: StatusCode,
    },
    /// The response is not a valid representation of the expected data.
    #[error("invalid {0} response")]
    InvalidResponse(&'static str),
    /// The issuer does not advertise device authorization.
    #[error("the authorization server does not support device authorization")]
    NoDeviceEndpoint,
    /// The user has not completed authorization.
    #[error("device authorization is pending")]
    AuthorizationPending,
    /// The authorization server asks for a lower polling rate.
    #[error("device authorization polling must slow down")]
    SlowDown,
    /// The user refused the device's request for authorization.
    #[error("device authorization was denied")]
    AccessDenied,
    /// The device authorization expired before completion.
    #[error("device authorization expired")]
    DeviceExpired,
    /// The output device refused the login prompt.
    #[error("could not display device authorization prompt")]
    DeviceUi(#[source] io::Error),
    /// The authorization server rejected the presented grant.
    #[error("the authorization server rejected the grant")]
    InvalidGrant,
    /// The authorization server rejected the requested scope.
    #[error("the authorization server rejected the requested scope")]
    InvalidScope,
    /// The authorization server rejected the supplied client credentials.
    #[error("the authorization server rejected the client credentials")]
    InvalidClient,
    /// No supported shared-secret authentication method is advertised.
    #[error("the authorization server does not support client secret authentication")]
    UnsupportedClientAuthentication,
    /// The authorization server returned a different OAuth error.
    #[error("the authorization server rejected the OAuth request")]
    OAuthRejected,
    /// Token storage returned an invalid entry.
    #[error("invalid stored token record")]
    InvalidStore,
    /// A file operation for token storage failed.
    #[error("token storage failed: {0}")]
    StoreIo(#[source] io::Error),
    /// The worker for a file operation did not complete.
    #[error("token storage operation did not complete")]
    StorageTask,
    /// Another process held the token lock too long.
    #[error("timed out waiting for the token storage lock")]
    LockTimeout,
    /// The OS credential store could not complete an operation.
    #[error("the system keyring is unavailable; use oidc_token_store=file to use private files")]
    KeyringUnavailable,
    /// The OS credential store did not finish before its deadline.
    #[error("the system keyring did not respond within five seconds")]
    KeyringTimeout,
    /// The configured client secret could not be read.
    #[error("could not read the OAuth client secret file: {0}")]
    SecretIo(#[source] io::Error),
    /// The client secret file is not private.
    #[error("the OAuth client secret file must have permissions 0600")]
    SecretPermissions,
    /// The supplied client secret has no value.
    #[error("the OAuth client secret is empty")]
    EmptySecret,
}

/// Displays the device verification instructions without receiving any OAuth tokens.
pub trait DeviceFlowUi {
    /// Shows the verification URL and code, optionally with a URL containing the code.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the verification instructions cannot be displayed.
    fn show(
        &self,
        verification_uri: &Url,
        user_code: &str,
        complete: Option<&Url>,
    ) -> io::Result<()>;
}

/// The non-secret issuer and expiration information from a successful login.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Login {
    /// The discovered or configured issuer.
    pub issuer: Url,
    /// Absolute access token expiration as Unix seconds, when advertised by the issuer.
    pub expires_at: Option<u64>,
}

/// Selects credentials and manages OAuth authorization for a single configured API host.
pub struct Authenticator {
    http: Client,
    host: Host,
    store: Store,
    access_token: Option<EnvCredential>,
    client_secret: Option<EnvCredential>,
    machine: Mutex<Option<TokenSet>>,
    #[cfg(test)]
    test_sleep: Option<Box<dyn Fn(std::time::Duration) + Send + Sync>>,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator").finish_non_exhaustive()
    }
}

impl Authenticator {
    /// Binds authentication to a host and the directory in which to store its tokens.
    ///
    /// The HTTP client must reject redirects, including redirects from credential-bearing
    /// POSTs, and must not carry API request headers (particularly credentials).
    #[must_use]
    pub fn new(http: Client, host: Host, state: PathBuf) -> Self {
        let env = ci_env();
        Self {
            http,
            store: Store::new(state, &host.apiurl, host.token_store),
            host,
            access_token: env.access_token.clone(),
            client_secret: env.client_secret.clone(),
            machine: Mutex::new(None),
            #[cfg(test)]
            test_sleep: None,
        }
    }

    /// Restricts unscoped environment credentials to a separately selected API host.
    #[must_use]
    pub fn without_ci_env(mut self) -> Self {
        self.access_token = None;
        self.client_secret = None;
        self
    }

    /// Returns the current token, refreshing it if needed but never starting device authorization.
    ///
    /// # Errors
    ///
    /// Returns an error if configured credentials cannot be read, acquired or refreshed.
    pub async fn token(&self) -> Result<Option<String>, AuthError> {
        if let Some(token) = self.env_token()? {
            return Ok(Some(token.to_owned()));
        }
        if self.is_machine() {
            return self.proactive_machine_token().await;
        }
        Ok(self.user_token(None).await?.map(|token| token.access_token))
    }

    /// Responds once to a resource's authentication challenge using the previously rejected token.
    ///
    /// # Errors
    ///
    /// Returns an error if credentials cannot be obtained or interactive login is required
    /// but no UI is supplied.
    pub async fn after_unauthorized(
        &self,
        challenge: &HeaderMap,
        rejected: Option<&str>,
        ui: Option<&(dyn DeviceFlowUi + Sync)>,
    ) -> Result<Option<String>, AuthError> {
        if self.env_token()?.is_some() {
            return Ok(None);
        }
        let challenge = Challenge::parse(challenge)?;
        if challenge.insufficient_scope {
            return Err(AuthError::InsufficientScope);
        }
        if self.is_machine() {
            let mut cached = self.machine.lock().await;
            if let Some(token) = cached.as_ref()
                && token.usable(rejected)
            {
                return Ok(Some(token.access_token.clone()));
            }
            let token = self.acquire_machine(&challenge).await?;
            let access = token.access_token.clone();
            *cached = Some(token);
            return Ok(Some(access));
        }
        if let Some(token) = self.user_token(rejected).await? {
            return Ok(Some(token.access_token));
        }
        let ui = ui.ok_or(AuthError::LoginRequired)?;
        Ok(Some(self.login_device(&challenge, ui).await?.access_token))
    }

    /// Logs in explicitly; `force` acquires new credentials even if a usable token exists.
    ///
    /// # Errors
    ///
    /// Returns an error if login is bypassed, denied, or cannot be completed or persisted.
    pub async fn login(
        &self,
        challenge: &HeaderMap,
        ui: &(dyn DeviceFlowUi + Sync),
        force: bool,
    ) -> Result<Login, AuthError> {
        if self.env_token()?.is_some() {
            return Err(AuthError::ExternalToken);
        }
        if self.is_machine() {
            let mut cached = self.machine.lock().await;
            if !force
                && let Some(token) = cached.as_ref()
                && token.usable(None)
                && !token.near_expiry()
            {
                return Ok(token.login());
            }
            let token = self.acquire_machine(&Challenge::parse(challenge)?).await?;
            let login = token.login();
            *cached = Some(token);
            return Ok(login);
        }
        if !force && let Some(token) = self.user_token(None).await? {
            return Ok(token.login());
        }
        Ok(self
            .login_device(&Challenge::parse(challenge)?, ui)
            .await?
            .login())
    }

    /// Deletes locally stored tokens and attempts to revoke the stored refresh token.
    ///
    /// # Errors
    ///
    /// Returns an error if local credentials could not be removed.
    pub async fn logout(&self) -> Result<(), AuthError> {
        *self.machine.lock().await = None;
        let lock = self.store.lock().await?;
        let token = match self
            .store
            .get_for_logout()
            .await
            .and_then(|token| validate_stored(&self.host, token))
        {
            Ok(token) => token,
            Err(_) => {
                tracing::warn!("could not read the stored token for revocation");
                None
            }
        };
        let local = self.store.delete().await;
        drop(lock);
        if let Some(token) = token
            && let (Some(endpoint), Some(refresh)) = (
                token.revocation_endpoint.as_ref(),
                token.refresh_token.as_deref(),
            )
            && self
                .revoke(endpoint, &token.client_id, refresh)
                .await
                .is_err()
        {
            tracing::warn!("could not revoke the stored refresh token");
        }
        local
    }

    /// Reads the configured login claim from the current access token for display only.
    ///
    /// No JWT signature is verified, and the result must not be used for authorization.
    ///
    /// # Errors
    ///
    /// Returns an error if the current token cannot be read or refreshed.
    pub async fn current_login(&self) -> Result<Option<String>, AuthError> {
        Ok(self
            .token()
            .await?
            .and_then(|token| token::claim(&token, &self.host.login_claim)))
    }

    /// Return a local cache namespace for the configured credentials without refreshing them.
    ///
    /// This value separates cached inputs; it is not proof of authorization or identity.
    /// Opaque credentials use a digest of the credential and therefore invalidate the
    /// snapshot when the credential changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured credential store cannot be read.
    pub async fn build_cache_scope(&self) -> Result<String, AuthError> {
        cache_scope(
            &self.host,
            self.env_token()?,
            self.is_machine(),
            self.stored_token(),
        )
        .await
    }

    pub(crate) fn env_token(&self) -> Result<Option<&str>, AuthError> {
        environment_token(self.access_token.as_ref())
    }

    fn is_machine(&self) -> bool {
        is_machine(&self.host, self.client_secret.is_some())
    }

    async fn proactive_machine_token(&self) -> Result<Option<String>, AuthError> {
        let mut cached = self.machine.lock().await;
        if let Some(token) = cached.as_ref()
            && token.usable(None)
            && (self.host.issuer.is_none() || !token.near_expiry())
        {
            return Ok(Some(token.access_token.clone()));
        }
        if self.host.issuer.is_none() {
            return Ok(None);
        }
        let token = self.acquire_machine(&Challenge::default()).await?;
        let access = token.access_token.clone();
        *cached = Some(token);
        Ok(Some(access))
    }

    async fn acquire_machine(&self, challenge: &Challenge) -> Result<TokenSet, AuthError> {
        let file_secret;
        let secret = if let Some(secret) = &self.client_secret {
            secret.get()?
        } else if let Some(path) = &self.host.client_secret_file {
            file_secret = store::read_client_secret(path).await?;
            if file_secret.is_empty() {
                return Err(AuthError::EmptySecret);
            }
            &file_secret
        } else {
            return Err(AuthError::EmptySecret);
        };
        let (issuer, metadata) = self.discover(challenge).await?;
        self.client_credentials(issuer, metadata, secret).await
    }

    async fn stored_token(&self) -> Result<Option<TokenSet>, AuthError> {
        stored_token(&self.host, &self.store).await
    }

    async fn user_token(&self, rejected: Option<&str>) -> Result<Option<TokenSet>, AuthError> {
        let Some(initial) = self.stored_token().await? else {
            return Ok(None);
        };
        if !initial.should_refresh(rejected) {
            return Ok(initial.usable(rejected).then_some(initial));
        }

        let _guard = self.store.lock().await?;
        let Some(mut token) = self.stored_token().await? else {
            return Ok(None);
        };
        let changed = token.access_token != initial.access_token
            || token.refresh_token != initial.refresh_token
            || token.expires_at != initial.expires_at;
        if (changed && token.usable(rejected)) || !token.should_refresh(rejected) {
            return Ok(token.usable(rejected).then_some(token));
        }
        let Some(refresh) = &token.refresh_token else {
            return Ok(None);
        };
        match self.refresh(&token, refresh).await {
            Ok(response) => token.update(response)?,
            Err(AuthError::InvalidGrant) => {
                self.store.discard().await?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        self.store.set(&token).await?;
        Ok(token.usable(rejected).then_some(token))
    }

    async fn login_device(
        &self,
        challenge: &Challenge,
        ui: &(dyn DeviceFlowUi + Sync),
    ) -> Result<TokenSet, AuthError> {
        let (issuer, metadata) = self.discover(challenge).await?;
        let token = self.device(issuer, metadata, ui).await?;
        let _guard = self.store.lock().await?;
        self.store.set(&token).await?;
        Ok(token)
    }
}

/// Whether a build cache scope may use the process-wide CI credentials.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
pub enum CacheScopeEnvironment {
    /// Apply CI credentials for the active API host.
    ActiveHost,
    /// Never apply CI credentials for a secondary API host.
    Ignore,
}

/// Reads the build cache namespace without constructing an HTTP client or refreshing credentials.
///
/// # Errors
///
/// Returns an error if the environment access token is invalid or stored credentials cannot be read.
#[cfg(target_os = "linux")]
pub async fn build_cache_scope(
    host: &Host,
    state: PathBuf,
    mode: TokenMode,
    environment: CacheScopeEnvironment,
) -> Result<String, AuthError> {
    let (access_token, has_client_secret) = match environment {
        CacheScopeEnvironment::ActiveHost => {
            let env = ci_env();
            (
                environment_token(env.access_token.as_ref())?,
                env.client_secret.is_some(),
            )
        }
        CacheScopeEnvironment::Ignore => (None, false),
    };
    cache_scope(
        host,
        access_token,
        is_machine(host, has_client_secret),
        async { stored_token(host, &Store::new(state, &host.apiurl, mode)).await },
    )
    .await
}

fn environment_token(credential: Option<&EnvCredential>) -> Result<Option<&str>, AuthError> {
    credential.map(EnvCredential::get).transpose()
}

fn is_machine(host: &Host, has_client_secret: bool) -> bool {
    has_client_secret || host.client_secret_file.is_some()
}

async fn stored_token(host: &Host, store: &Store) -> Result<Option<TokenSet>, AuthError> {
    validate_stored(host, store.get().await?)
}

fn validate_stored(host: &Host, token: Option<TokenSet>) -> Result<Option<TokenSet>, AuthError> {
    let Some(token) = token else {
        return Ok(None);
    };
    if !token.is_compatible(host) {
        return Ok(None);
    }
    if !token::valid_access_token(&token.access_token) {
        return Err(AuthError::InvalidStore);
    }
    validate_issuer(&token.issuer, host.allow_http)?;
    validate_url(&token.token_endpoint, host.allow_http)?;
    if let Some(endpoint) = &token.revocation_endpoint {
        validate_url(endpoint, host.allow_http)?;
    }
    Ok(Some(token))
}

async fn cache_scope(
    host: &Host,
    access_token: Option<&str>,
    machine: bool,
    stored_token: impl Future<Output = Result<Option<TokenSet>, AuthError>>,
) -> Result<String, AuthError> {
    use sha2::{Digest as _, Sha256};
    use std::fmt::Write as _;

    let mut hash = Sha256::new();
    let mut field = |value: &[u8]| {
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value);
    };
    field(b"osc-build-cache-scope-v1");
    field(host.apiurl.as_str().as_bytes());
    field(host.client_id.as_bytes());
    if let Some(credential) = access_token {
        field(b"external");
        field(credential.as_bytes());
    } else if machine {
        field(b"machine");
        field(host.issuer.as_ref().map_or("", Url::as_str).as_bytes());
    } else if let Some(stored) = stored_token.await? {
        field(b"user");
        field(stored.issuer.as_str().as_bytes());
        if let Some(subject) = token::claim(&stored.access_token, "sub").filter(|s| !s.is_empty()) {
            field(b"subject");
            field(subject.as_bytes());
        } else {
            field(b"opaque");
            field(stored.access_token.as_bytes());
        }
    } else {
        field(b"anonymous");
    }
    let mut scope = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(scope, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(scope)
}

#[cfg(all(test, target_os = "linux"))]
mod cache_scope_tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use super::*;
    use crate::config::Config;

    #[tokio::test]
    async fn local_scope_tracks_user_changes_but_not_token_rotation_for_the_same_subject() {
        let state = tempfile::tempdir().expect("temporary token directory");
        let host =
            Config::load_with_env(None, Some("https://obs.example.test"), &[], None, |_| None)
                .expect("valid API configuration")
                .active;
        let store = Store::new(state.path().to_owned(), &host.apiurl, TokenMode::File);
        let scope = || {
            build_cache_scope(
                &host,
                state.path().to_owned(),
                TokenMode::File,
                CacheScopeEnvironment::Ignore,
            )
        };
        let anonymous = scope().await.expect("anonymous scope");
        let issuer = "https://issuer.example.test";
        let mut record = TokenSet::new(
            &host,
            Url::parse(issuer).expect("valid issuer"),
            serde_json::from_value(serde_json::json!({
                "issuer": issuer,
                "token_endpoint": format!("{issuer}/token"),
            }))
            .expect("valid provider metadata"),
            String::new(),
            token::TokenResponse {
                access_token: "initial".to_owned(),
                token_type: "Bearer".to_owned(),
                refresh_token: Some("unused-refresh-token".to_owned()),
                expires_in: Some(0),
                scope: None,
            },
        )
        .expect("valid stored token");
        let mut scopes = [const { String::new() }; 3];
        let tokens = [("alice", "one"), ("alice", "two"), ("bob", "three")];
        // Expired records still identify the local account without a refresh.
        for ((subject, signature), saved_scope) in tokens.into_iter().zip(&mut scopes) {
            let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({ "sub": subject }).to_string());
            record.access_token = format!("jwt.{claims}.{signature}");
            {
                let _lock = store.lock().await.expect("token lock");
                store.set(&record).await.expect("save local credentials");
            }
            *saved_scope = scope().await.expect("stored user scope");
        }
        assert_ne!(
            scopes[0], anonymous,
            "a login must not reuse the anonymous scope"
        );
        assert_eq!(
            scopes[0], scopes[1],
            "rotation for the same user keeps the scope"
        );
        assert_ne!(scopes[1], scopes[2], "switching accounts changes the scope");
    }
}
