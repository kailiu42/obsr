use std::{fmt, sync::Arc, time::SystemTime};

use aws_lc_rs::{constant_time, rand};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use reqwest::{
    RequestBuilder, StatusCode,
    header::{AUTHORIZATION, HeaderValue},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::{Verifier, VerifyError, discovery::Metadata, http, jwt::Jws, token};

const RANDOM_VALUE_BYTES: usize = 32;
const S256: &str = "S256";

/// Configuration for a confidential OpenID Connect client.
pub struct RelyingPartyConfig {
    /// Registered OAuth client identifier and expected ID token audience.
    pub client_id: String,
    /// Registered client credential for the token endpoint.
    pub client_secret: String,
    /// Registered login callback URL.
    pub redirect_uri: Url,
    /// Authorization scopes, including `openid`.
    pub scopes: Vec<String>,
    /// Registered URL to return to after provider logout.
    pub post_logout_redirect_uri: Url,
}

impl fmt::Debug for RelyingPartyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelyingPartyConfig")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// A browser redirect and the proof values for its one-time login attempt.
pub struct AuthorizationRequest {
    /// Provider authorization URL including state, nonce and the PKCE challenge.
    pub url: Url,
    /// Value that the caller must bind to the browser and check on callback.
    pub state: String,
    /// Value that the callback's ID token must contain.
    pub nonce: String,
    /// Secret value required to redeem the authorization code.
    pub pkce_verifier: String,
}

impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .finish_non_exhaustive()
    }
}

/// A refresh grant response whose ID token has not yet been verified.
#[must_use = "verify the refresh response before using its credentials"]
pub struct RefreshResponse {
    raw: TokenResponse,
    metadata: Arc<Metadata>,
    verifier: Arc<Verifier>,
}

impl RefreshResponse {
    /// Returns the rotated refresh token, if the provider issued one.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.raw.refresh_token.as_deref()
    }
}

impl fmt::Debug for RefreshResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshResponse").finish_non_exhaustive()
    }
}

/// Credentials returned by the token endpoint, omitted from debug output.
pub struct TokenSet {
    /// Access token, which still needs to be checked by the resource-server verifier.
    pub access_token: String,
    /// Refresh token, if issued or rotated by the provider.
    pub refresh_token: Option<String>,
    /// Verified ID token; a refresh response may omit it.
    pub id_token: Option<IdToken>,
    /// Access-token lifetime in seconds as reported by the provider.
    pub expires_in: Option<u64>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Verified identity claims and the original token for an optional logout hint.
pub struct IdToken {
    /// Compact signed ID token, omitted from debug output.
    pub raw: String,
    /// Verified nonempty subject identifier.
    pub subject: String,
    /// Optional provider session identifier.
    pub sid: Option<String>,
}

impl fmt::Debug for IdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdToken").finish_non_exhaustive()
    }
}

/// Failure to obtain or validate an OpenID Connect authorization result.
#[derive(Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum RpError {
    /// Discovery does not provide the endpoints or capabilities required for this operation.
    #[error("invalid identity provider metadata")]
    InvalidMetadata,
    /// The provider rejected an authorization code or refresh token as `invalid_grant`.
    #[error("identity provider rejected the grant")]
    InvalidGrant,
    /// The provider returned another OAuth error code, which must not be logged verbatim.
    #[error("identity provider rejected the token request")]
    Rejected(String),
    /// A required provider request failed or the provider could not serve it.
    #[error("identity provider unavailable")]
    IdpUnavailable,
    /// The token endpoint returned an invalid response, or the response belongs to another verifier.
    #[error("invalid identity provider token response")]
    InvalidResponse,
    /// The returned ID token failed verification.
    #[error("ID token verification failed")]
    InvalidIdToken(#[source] VerifyError),
    /// The ID token did not contain the expected authorization-request nonce.
    #[error("ID token nonce mismatch")]
    NonceMismatch,
    /// The operating environment failed to provide cryptographic randomness.
    #[error("could not generate authorization proof values")]
    Randomness,
}

impl fmt::Debug for RpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata => f.write_str("InvalidMetadata"),
            Self::InvalidGrant => f.write_str("InvalidGrant"),
            Self::Rejected(_) => f.debug_tuple("Rejected").finish_non_exhaustive(),
            Self::IdpUnavailable => f.write_str("IdpUnavailable"),
            Self::InvalidResponse => f.write_str("InvalidResponse"),
            Self::InvalidIdToken(error) => f.debug_tuple("InvalidIdToken").field(error).finish(),
            Self::NonceMismatch => f.write_str("NonceMismatch"),
            Self::Randomness => f.write_str("Randomness"),
        }
    }
}

impl RpError {
    /// Reports a provider discovery, transport or key-service failure.
    #[must_use]
    pub const fn is_unavailable(&self) -> bool {
        match self {
            Self::InvalidMetadata | Self::IdpUnavailable => true,
            Self::InvalidIdToken(error) => error.is_unavailable(),
            _ => false,
        }
    }
}

/// Performs authorization code login and refresh against a single trusted issuer.
pub struct RelyingParty {
    verifier: Arc<Verifier>,
    client_id: String,
    auth: HeaderValue,
    redirect_uri: Url,
    scope: String,
    post_logout_redirect_uri: Url,
}

impl fmt::Debug for RelyingParty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelyingParty").finish_non_exhaustive()
    }
}

impl RelyingParty {
    /// Creates a relying party without network requests, sharing the verifier's caches.
    #[must_use]
    pub fn new(verifier: Arc<Verifier>, config: RelyingPartyConfig) -> Self {
        Self {
            verifier,
            auth: http::client_secret_basic(&config.client_id, &config.client_secret),
            client_id: config.client_id,
            redirect_uri: config.redirect_uri,
            scope: config.scopes.join(" "),
            post_logout_redirect_uri: config.post_logout_redirect_uri,
        }
    }

    /// Starts a fresh authorization attempt using the S256 PKCE method.
    ///
    /// # Errors
    ///
    /// Returns an error if discovery fails, S256 is not supported, or randomness is unavailable.
    pub async fn authorization_request(&self) -> Result<AuthorizationRequest, RpError> {
        let metadata = self.metadata().await?;
        let mut url = metadata
            .authorization_endpoint
            .clone()
            .ok_or(RpError::InvalidMetadata)?;
        if metadata
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|methods| !methods.iter().any(|method| method == S256))
        {
            tracing::error!("OIDC provider does not support S256 PKCE");
            return Err(RpError::InvalidMetadata);
        }

        let mut random = [0; 3 * RANDOM_VALUE_BYTES];
        rand::fill(&mut random).map_err(|_| RpError::Randomness)?;
        let (state, remaining) = random.split_at(RANDOM_VALUE_BYTES);
        let (nonce, verifier) = remaining.split_at(RANDOM_VALUE_BYTES);
        let state = BASE64_URL_SAFE_NO_PAD.encode(state);
        let nonce = BASE64_URL_SAFE_NO_PAD.encode(nonce);
        let pkce_verifier = BASE64_URL_SAFE_NO_PAD.encode(verifier);
        let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", &self.scope),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", S256),
        ]);
        Ok(AuthorizationRequest {
            url,
            state,
            nonce,
            pkce_verifier,
        })
    }

    /// Redeems a code and checks the required ID token against the original nonce.
    ///
    /// # Errors
    ///
    /// Returns an error if the grant is rejected, the provider cannot serve the request,
    /// or the response or ID token is invalid.
    pub async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<TokenSet, RpError> {
        let grant = Grant::Code {
            code,
            pkce_verifier,
        };
        let grant_type = grant.name();
        let result = match self.token_request(grant).await {
            Ok((response, metadata)) => self.finish(response, &metadata, Some(nonce)).await,
            Err(error) => Err(error),
        };
        record_token_request(grant_type, &result);
        result
    }

    /// Redeems a refresh token and checks the token endpoint response without verifying identity.
    ///
    /// The caller can save a rotated refresh token before calling [`Self::verify_refresh`].
    ///
    /// # Errors
    ///
    /// Returns an error if the grant is rejected, the provider cannot serve the request,
    /// or the response has an invalid format.
    pub async fn refresh(&self, refresh_token: &str) -> Result<RefreshResponse, RpError> {
        let grant = Grant::Refresh(refresh_token);
        let grant_type = grant.name();
        let result = self.token_request(grant).await;
        record_token_request(grant_type, &result);
        let (raw, metadata) = result?;
        Ok(RefreshResponse {
            raw,
            metadata,
            verifier: Arc::clone(&self.verifier),
        })
    }

    /// Verifies any returned ID token without checking a nonce.
    ///
    /// The caller must compare the returned subject with the session identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the response came from another verifier, the ID token is invalid,
    /// or the provider cannot serve the keys needed to verify the token.
    pub async fn verify_refresh(&self, response: RefreshResponse) -> Result<TokenSet, RpError> {
        // Never use discovery from a different verifier to fetch or cache signing keys.
        if !Arc::ptr_eq(&self.verifier, &response.verifier) {
            return Err(RpError::InvalidResponse);
        }
        self.finish(response.raw, &response.metadata, None).await
    }

    /// Builds a provider logout URL, or returns `None` if the endpoint is not advertised.
    ///
    /// # Errors
    ///
    /// Returns an error if the issuer metadata cannot be obtained or validated.
    pub async fn end_session_url(
        &self,
        id_token_hint: Option<&str>,
    ) -> Result<Option<Url>, RpError> {
        let metadata = self.metadata().await?;
        Ok(metadata.end_session_endpoint.clone().map(|mut url| {
            let mut query = url.query_pairs_mut();
            query.extend_pairs([
                ("client_id", self.client_id.as_str()),
                (
                    "post_logout_redirect_uri",
                    self.post_logout_redirect_uri.as_str(),
                ),
            ]);
            if let Some(hint) = id_token_hint {
                query.append_pair("id_token_hint", hint);
            }
            drop(query);
            url
        }))
    }

    async fn metadata(&self) -> Result<Arc<Metadata>, RpError> {
        self.verifier.metadata().await.map_err(|error| match error {
            VerifyError::IdpUnavailable => RpError::IdpUnavailable,
            _ => RpError::InvalidMetadata,
        })
    }

    async fn token_request(
        &self,
        grant: Grant<'_>,
    ) -> Result<(TokenResponse, Arc<Metadata>), RpError> {
        let metadata = self.metadata().await?;
        let endpoint = metadata
            .token_endpoint
            .as_ref()
            .ok_or(RpError::InvalidMetadata)?;
        let request = self
            .verifier
            .client
            .post(endpoint.clone())
            .header(AUTHORIZATION, self.auth.clone());
        let grant_type = grant.name();
        let request = match grant {
            Grant::Code {
                code,
                pkce_verifier,
            } => request.form(&[
                ("grant_type", grant_type),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("code_verifier", pkce_verifier),
            ]),
            Grant::Refresh(refresh_token) => {
                request.form(&[("grant_type", grant_type), ("refresh_token", refresh_token)])
            }
        };
        let response = token_response(request).await;
        if matches!(response, Err(RpError::IdpUnavailable)) {
            self.verifier.discovery.invalidate(&metadata);
        }
        let response = response?;
        if !response.token_type.eq_ignore_ascii_case("Bearer")
            || response.access_token.is_empty()
            || response
                .refresh_token
                .as_ref()
                .is_some_and(String::is_empty)
        {
            return Err(RpError::InvalidResponse);
        }
        Ok((response, metadata))
    }

    async fn finish(
        &self,
        response: TokenResponse,
        metadata: &Arc<Metadata>,
        expected_nonce: Option<&str>,
    ) -> Result<TokenSet, RpError> {
        let id_token = match response.id_token {
            Some(raw) => Some(self.verify_id_token(raw, metadata, expected_nonce).await?),
            None if expected_nonce.is_some() => return Err(RpError::InvalidResponse),
            None => None,
        };
        Ok(TokenSet {
            access_token: response.access_token,
            refresh_token: response.refresh_token,
            id_token,
            expires_in: response.expires_in,
        })
    }

    async fn verify_id_token(
        &self,
        raw: String,
        metadata: &Arc<Metadata>,
        expected_nonce: Option<&str>,
    ) -> Result<IdToken, RpError> {
        let invalid = RpError::InvalidIdToken;
        let jws = Jws::parse(&raw)
            .map_err(invalid)?
            .ok_or(invalid(VerifyError::MalformedToken))?;
        let claims = self
            .verifier
            .verify_jws_claims(jws, metadata)
            .await
            .map_err(invalid)?;
        let map = claims
            .as_object()
            .ok_or(invalid(VerifyError::InvalidClaims))?;
        if token::string_claim(map, "iss").map_err(invalid)? != Some(metadata.issuer.as_str()) {
            return Err(invalid(VerifyError::InvalidIssuer));
        }
        let aud = map.get("aud").ok_or(invalid(VerifyError::InvalidClaims))?;
        let multiple_audiences = check_id_audience(aud, &self.client_id).map_err(invalid)?;
        let azp = token::string_claim(map, "azp").map_err(invalid)?;
        if (multiple_audiences || azp.is_some()) && azp != Some(self.client_id.as_str()) {
            return Err(invalid(VerifyError::InvalidAudience));
        }
        let exp = token::date_claim(map, "exp").map_err(invalid)?;
        if exp.is_none() || !map.contains_key("iat") {
            return Err(invalid(VerifyError::InvalidClaims));
        }
        let now = SystemTime::now();
        token::validate_expiration(exp, now, self.verifier.clock_skew).map_err(invalid)?;
        token::validate_start_times(map, now, self.verifier.clock_skew).map_err(invalid)?;
        if let Some(expected) = expected_nonce {
            let nonce = token::string_claim(map, "nonce").map_err(invalid)?;
            if !nonce.is_some_and(|actual| {
                constant_time::verify_slices_are_equal(actual.as_bytes(), expected.as_bytes())
                    .is_ok()
            }) {
                return Err(RpError::NonceMismatch);
            }
        }
        let subject = token::string_claim(map, "sub")
            .map_err(invalid)?
            .filter(|subject| !subject.is_empty())
            .ok_or(invalid(VerifyError::InvalidClaims))?
            .to_owned();
        let sid = token::string_claim(map, "sid")
            .map_err(invalid)?
            .map(str::to_owned);
        Ok(IdToken { raw, subject, sid })
    }
}

enum Grant<'a> {
    Code {
        code: &'a str,
        pkce_verifier: &'a str,
    },
    Refresh(&'a str),
}

impl Grant<'_> {
    fn name(&self) -> &'static str {
        match self {
            Self::Code { .. } => "authorization_code",
            Self::Refresh(_) => "refresh_token",
        }
    }
}

fn record_token_request<T>(grant_type: &'static str, result: &Result<T, RpError>) {
    let label = match result {
        Ok(_) => "success",
        Err(error) if error.is_unavailable() => "unavailable",
        Err(_) => "rejected",
    };
    metrics::counter!("obsr_oidc_token_requests_total", "grant" => grant_type, "result" => label)
        .increment(1);
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

async fn token_response(request: RequestBuilder) -> Result<TokenResponse, RpError> {
    let response = request.send().await.map_err(|_| RpError::IdpUnavailable)?;
    match response.status() {
        StatusCode::OK => http::read_json(response).await.map_err(response_error),
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => {
            let body: ErrorResponse = http::read_json(response).await.map_err(response_error)?;
            Err(match body.error.as_str() {
                "invalid_grant" => RpError::InvalidGrant,
                "" => RpError::InvalidResponse,
                _ => RpError::Rejected(body.error),
            })
        }
        status if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS => {
            Err(RpError::IdpUnavailable)
        }
        _ => Err(RpError::InvalidResponse),
    }
}

fn response_error(error: http::JsonError) -> RpError {
    match error {
        http::JsonError::Unavailable => RpError::IdpUnavailable,
        http::JsonError::Invalid => RpError::InvalidResponse,
    }
}

fn check_id_audience(audience: &Value, client_id: &str) -> Result<bool, VerifyError> {
    if let Some(audience) = audience.as_str() {
        return if audience == client_id {
            Ok(false)
        } else {
            Err(VerifyError::InvalidAudience)
        };
    }
    let audience = audience.as_array().ok_or(VerifyError::InvalidClaims)?;
    let mut matches = false;
    for value in audience {
        matches |= value.as_str().ok_or(VerifyError::InvalidClaims)? == client_id;
    }
    if !matches {
        return Err(VerifyError::InvalidAudience);
    }
    Ok(audience.len() > 1)
}
