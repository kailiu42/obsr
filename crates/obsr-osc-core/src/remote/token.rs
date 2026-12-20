//! Owner-scoped operation-token management and single-request token triggering.

use std::fmt;

use obsr_model::types::{Login, TriggerOperation, TriggerTokenId};
use obsr_model::xml;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::header::HeaderValue;
use reqwest::{Method, Response, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

use super::Remote;
use crate::api::{ApiError, QueryValue, RequestBody};
use crate::auth::AuthError;

/// A token command failure; server-controlled text is never exposed in diagnostics.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The credential is empty, masked, or not usable in an authorization header.
    #[error("provide the original, unmasked operation token")]
    InvalidCredential,
    /// The server did not return a usable success receipt.
    #[error("the server did not return a valid token response")]
    InvalidResponse,
    /// The request or response transport failed.
    #[error("could not complete the operation-token request")]
    Transport,
    /// Management requires an OIDC session.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// An HTTP error without a recognized OBS code.
    #[error("HTTP {0}")]
    Http(StatusCode),
    /// An HTTP error with a recognized OBS code.
    #[error("HTTP {status}: {code}")]
    Obs {
        /// HTTP status received from the API.
        status: StatusCode,
        /// A recognized, fixed OBS error code, not arbitrary server text.
        code: &'static str,
    },
}

impl TokenError {
    fn from_api(error: ApiError) -> Self {
        match error {
            ApiError::Http {
                code: status,
                error_code,
                status: document,
                ..
            } => {
                let code = error_code
                    .as_deref()
                    .and_then(known_code)
                    .or_else(|| known_code(&document?.code));
                match code {
                    Some(code) => Self::Obs { status, code },
                    None => Self::Http(status),
                }
            }
            ApiError::Auth(error) => Self::Auth(error),
            _ => Self::Transport,
        }
    }
}

fn known_code(code: &str) -> Option<&'static str> {
    [
        "bad_request",
        "change_userinfo_no_permission",
        "forbidden",
        "invalid_parameter",
        "invalid_token",
        "invalid_token_type",
        "missing_parameter",
        "missing_parameter_error",
        "no_release_target_found",
        "non_existent_repository",
        "not_enabled_token",
        "not_found",
        "permission_denied",
        "service_failed",
        "service_not_found",
        "token_conflict",
        "token_type_mismatch",
        "tokens_unavailable",
        "unknown_arch",
        "unknown_package",
        "unknown_project",
        "unknown_repository",
        "unsupported",
    ]
    .into_iter()
    .find(|known| *known == code)
}

/// A credential that can be used once to authorize an operation request.
pub struct TriggerCredential(HeaderValue);

impl fmt::Debug for TriggerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TriggerCredential([redacted])")
    }
}

impl TriggerCredential {
    /// Prepare the original secret for use only as an authorization header.
    ///
    /// # Errors
    ///
    /// Rejects the display mask, whitespace, or a value unusable as an HTTP credential.
    pub fn new(secret: &str) -> Result<Self, TokenError> {
        if !usable_secret(secret) {
            return Err(TokenError::InvalidCredential);
        }
        let header = format!("Token {secret}")
            .parse::<HeaderValue>()
            .map_err(|_| TokenError::InvalidCredential)?;
        Ok(Self(header))
    }
}

fn usable_secret(secret: &str) -> bool {
    !is_masked_or_empty(secret) && secret.bytes().all(|byte| byte.is_ascii_graphic())
}

fn is_masked_or_empty(secret: &str) -> bool {
    secret.bytes().all(|byte| byte == b'*')
}

/// Optional selectors; the server decides whether they apply to the token's operation.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct TriggerSelection<'a> {
    /// Source project selector.
    pub project: Option<&'a str>,
    /// Source package or package flavor selector.
    pub package: Option<&'a str>,
    /// Source repository selector.
    pub repository: Option<&'a str>,
    /// Source architecture selector.
    pub architecture: Option<&'a str>,
    /// Destination project filter for manual release.
    pub target_project: Option<&'a str>,
    /// Destination repository filter for manual release.
    pub target_repository: Option<&'a str>,
    /// Upstream release-tag selector, unsupported by OBSR.
    pub set_release: Option<&'a str>,
}

/// Token metadata with no reusable credential.
#[derive(Debug)]
#[non_exhaustive]
pub struct TokenInfo {
    /// Numeric ID used to delete the token.
    pub id: TriggerTokenId,
    /// Operation wire name, including kinds returned by upstream.
    pub operation: String,
    /// Optional owner-supplied description.
    pub description: Option<String>,
    /// Whether the token is enabled.
    pub enabled: bool,
    /// Project to which the token's package is bound.
    pub project: Option<String>,
    /// Package to which the token is bound.
    pub package: Option<String>,
    /// Most recent trigger time reported by the server.
    pub triggered_at: Option<String>,
}

/// The newly issued secret and its separate management ID.
pub struct CreatedToken {
    /// Numeric ID used to delete the token.
    pub id: TriggerTokenId,
    secret: String,
}

impl fmt::Debug for CreatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedToken")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl CreatedToken {
    /// Return the one-time creation secret for display.
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

impl Remote<'_> {
    /// List metadata for the current OIDC identity without returning any credentials.
    ///
    /// # Errors
    ///
    /// Returns a message without sensitive server text if the request or decode fails.
    pub async fn tokens(&self, login: &Login) -> Result<Vec<TokenInfo>, TokenError> {
        let response = self
            .send(
                Method::GET,
                &["person", login.as_str(), "token"],
                &[],
                RequestBody::Empty,
            )
            .await
            .map_err(TokenError::from_api)?;
        let TokenDirectory { mut entries } = token_document(response, "directory").await?;
        // Upstream can return the cleartext. Discard the credential field and
        // omit any metadata fields reflecting it, even in another entry.
        let cleartext: Vec<_> = entries
            .iter_mut()
            .filter_map(|entry| entry.string.take())
            .filter(|secret| !is_masked_or_empty(secret))
            .collect();
        Ok(entries
            .into_iter()
            .map(|entry| entry.into_info(&cleartext))
            .collect())
    }

    /// Create a token for an explicit operation and optional project/package binding.
    ///
    /// # Errors
    ///
    /// Returns an error if the API rejects creation or omits a usable ID or secret.
    pub async fn create_token(
        &self,
        login: &Login,
        operation: TriggerOperation,
        binding: Option<(&str, &str)>,
    ) -> Result<CreatedToken, TokenError> {
        let mut query = vec![
            ("cmd", QueryValue::Text("create")),
            ("operation", QueryValue::Text(operation.as_str())),
        ];
        if let Some((project, package)) = binding {
            query.extend([
                ("project", QueryValue::Text(project)),
                ("package", QueryValue::Text(package)),
            ]);
        }
        let response = self
            .send(
                Method::POST,
                &["person", login.as_str(), "token"],
                &query,
                RequestBody::Empty,
            )
            .await
            .map_err(TokenError::from_api)?;
        let receipt: CreationReceipt = token_document(response, "status").await?;
        if receipt.code != "ok" {
            return Err(TokenError::InvalidResponse);
        }
        let mut secret = None;
        let mut id = None;
        for data in receipt.data {
            match data.name.as_str() {
                "token" if secret.is_none() => secret = Some(data.value),
                "id" if id.is_none() => id = Some(data.value),
                "token" | "id" => return Err(TokenError::InvalidResponse),
                _ => {}
            }
        }
        let id = id
            .and_then(|id| TriggerTokenId::try_from(id.parse::<i64>().ok()?).ok())
            .ok_or(TokenError::InvalidResponse)?;
        let secret = secret
            .filter(|secret| usable_secret(secret))
            .ok_or(TokenError::InvalidResponse)?;
        Ok(CreatedToken { id, secret })
    }

    /// Revoke a token by its numeric ID using the current OIDC identity.
    ///
    /// # Errors
    ///
    /// Returns an error if revocation was refused or the success receipt was invalid.
    pub async fn delete_token(&self, login: &Login, id: TriggerTokenId) -> Result<(), TokenError> {
        let response = self
            .send(
                Method::DELETE,
                &["person", login.as_str(), "token", &id.to_string()],
                &[],
                RequestBody::Empty,
            )
            .await
            .map_err(TokenError::from_api)?;
        check_receipt(response).await
    }

    /// Execute the operation selected by the credential, without sending OIDC credentials.
    ///
    /// A successful receipt is not a confirmation that artifacts have been published.
    ///
    /// # Errors
    ///
    /// Returns an error on request or receipt failure without following redirects or resending.
    pub async fn trigger_token(
        &self,
        credential: TriggerCredential,
        selection: TriggerSelection<'_>,
    ) -> Result<(), TokenError> {
        let query: Vec<_> = [
            ("project", selection.project),
            ("package", selection.package),
            ("repository", selection.repository),
            ("architecture", selection.architecture),
            ("targetproject", selection.target_project),
            ("targetrepository", selection.target_repository),
            ("setrelease", selection.set_release),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some((key, QueryValue::Text(value?))))
        .collect();
        let url = self
            .base
            .join(&["trigger"], &query)
            .map_err(TokenError::from_api)?;
        let response = self
            .client
            .send_operation_trigger(url, credential.0)
            .await
            .map_err(TokenError::from_api)?;
        check_receipt(response).await
    }
}

#[derive(Deserialize)]
struct TokenDirectory {
    #[serde(rename = "entry", default)]
    entries: Vec<ListedToken>,
}

#[derive(Deserialize)]
struct ListedToken {
    #[serde(rename = "@id")]
    id: TriggerTokenId,
    #[serde(rename = "@kind")]
    operation: String,
    #[serde(rename = "@string")]
    string: Option<String>,
    #[serde(rename = "@description")]
    description: Option<String>,
    #[serde(rename = "@enabled")]
    enabled: Option<bool>,
    #[serde(rename = "@project")]
    project: Option<String>,
    #[serde(rename = "@package")]
    package: Option<String>,
    #[serde(rename = "@triggered_at")]
    triggered_at: Option<String>,
}

impl ListedToken {
    fn into_info(self, cleartext: &[String]) -> TokenInfo {
        let safe = |value: &str| {
            !cleartext
                .iter()
                .any(|secret| value.contains(secret.as_str()))
        };
        let clean = |value: Option<String>| value.filter(|value| !value.is_empty() && safe(value));
        TokenInfo {
            id: self.id,
            operation: if safe(&self.operation) {
                self.operation
            } else {
                "[redacted]".into()
            },
            description: clean(self.description),
            enabled: self.enabled.unwrap_or(true),
            project: clean(self.project),
            package: clean(self.package),
            triggered_at: clean(self.triggered_at),
        }
    }
}

#[derive(Deserialize)]
struct Receipt {
    #[serde(rename = "@code")]
    code: String,
}

#[derive(Deserialize)]
struct CreationReceipt {
    #[serde(rename = "@code")]
    code: String,
    #[serde(default)]
    data: Vec<ReceiptData>,
}

#[derive(Deserialize)]
struct ReceiptData {
    #[serde(rename = "@name")]
    name: String,
    #[serde(rename = "$text", default)]
    value: String,
}

async fn check_receipt(response: Response) -> Result<(), TokenError> {
    let receipt: Receipt = token_document(response, "status").await?;
    if receipt.code != "ok" {
        return Err(TokenError::InvalidResponse);
    }
    Ok(())
}

async fn token_document<T: DeserializeOwned>(
    response: Response,
    root: &str,
) -> Result<T, TokenError> {
    let bytes = response.bytes().await.map_err(|_| TokenError::Transport)?;
    let text = str::from_utf8(&bytes).map_err(|_| TokenError::InvalidResponse)?;
    // The XML deserializer alone does not enforce the root element's name.
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag) | Event::Empty(tag)) if tag.name().as_ref() == root => break,
            Ok(Event::Decl(_) | Event::Comment(_) | Event::PI(_)) => {}
            Ok(Event::Text(text)) if text.trim().is_empty() => {}
            _ => return Err(TokenError::InvalidResponse),
        }
    }
    xml::from_str(text).map_err(|_| TokenError::InvalidResponse)
}
