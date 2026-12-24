use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use obsr_config::{components::McpConfig, sections::ApiOidcConfig};
use obsr_oidc::{IntrospectionConfig, VerifiedToken, Verifier, VerifierConfig, VerifyError};
use sqlx::PgPool;

use super::{AuthPolicy, Principal, identity::Identity};
use crate::authz::Authz;
use crate::error::ApiError;

pub(crate) struct Bearer {
    pub(crate) verifier: Arc<Verifier>,
    pub(crate) identity: Identity,
    challenge: HeaderValue,
    mcp_audiences: Option<[String; 2]>,
}

impl Bearer {
    pub(crate) fn new(
        config: &ApiOidcConfig,
        pool: PgPool,
        authz: &Authz,
        metadata_url: &url::Url,
        mcp: Option<&McpConfig>,
    ) -> anyhow::Result<Self> {
        let mcp_audiences = mcp.map(|mcp| [mcp.rw_audience().into(), mcp.ro_audience().into()]);
        anyhow::ensure!(
            !mcp_audiences.as_ref().is_some_and(|reserved| {
                config.audiences.iter().any(|aud| reserved.contains(aud))
            }),
            "public OIDC audiences must not overlap MCP audiences"
        );
        let challenge = HeaderValue::from_str(&format!(
            "Bearer realm=\"obsr\", resource_metadata=\"{metadata_url}\""
        ))?;
        let verifier = Verifier::new(VerifierConfig {
            issuer: config.issuer.clone(),
            audiences: config.audiences.clone(),
            clock_skew: config.clock_skew.as_std(),
            jwks_cache_ttl: config.jwks_cache_ttl.as_std(),
            insecure_allow_http_issuer: config.insecure_allow_http_issuer,
            ca_file: config.ca_file.clone(),
            introspection: config
                .introspection
                .as_ref()
                .map(|settings| IntrospectionConfig {
                    client_id: settings.client_id.clone(),
                    client_secret: settings.client_secret.expose().into(),
                    cache_ttl: settings.cache_ttl.as_std(),
                }),
        })?;
        Ok(Self {
            verifier: Arc::new(verifier),
            identity: Identity::new(pool, config, authz.clone()),
            challenge,
            mcp_audiences,
        })
    }

    pub(crate) async fn verify(&self, token: &str) -> Result<VerifiedToken, VerifyError> {
        let verified = self.verifier.verify(token).await?;
        if self
            .mcp_audiences
            .as_ref()
            .is_some_and(|reserved| verified.audiences.iter().any(|aud| reserved.contains(aud)))
        {
            return Err(VerifyError::InvalidAudience);
        }
        Ok(verified)
    }

    pub(crate) async fn authenticate(
        &self,
        policy: AuthPolicy,
        headers: &HeaderMap,
        authz: &Authz,
    ) -> Result<Principal, ApiError> {
        if policy == AuthPolicy::Public {
            return Ok(Principal::Anonymous);
        }
        if policy == AuthPolicy::AnonymousOnly {
            return if authz.settings().await?.anonymous {
                Ok(Principal::Anonymous)
            } else {
                Err(self.unauthorized(None))
            };
        }

        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            if policy == AuthPolicy::AnonymousIfAllowed && authz.settings().await?.anonymous {
                return Ok(Principal::Anonymous);
            }
            return Err(self.unauthorized(None));
        };
        let text = value.to_str().map_err(|_| self.unauthorized(None))?;
        let (scheme, token) = text.split_once(' ').unwrap_or((text, ""));
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(self.unauthorized(None));
        }
        let token = token.trim_start_matches(' ');
        if values.next().is_some() || !valid_bearer(token) {
            return Err(self.unauthorized(Some("Malformed bearer token")));
        }
        let token = self.verify(token).await.map_err(|error| {
            if error.is_unavailable() {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "identity_provider_unavailable",
                    "Identity provider unavailable",
                )
                .header(header::RETRY_AFTER, HeaderValue::from_static("30"))
            } else {
                self.unauthorized(Some(error.rfc6750_description()))
            }
        })?;
        self.identity.resolve(token).await
    }

    fn unauthorized(&self, description: Option<&'static str>) -> ApiError {
        let challenge = if let Some(description) = description {
            HeaderValue::from_str(&format!(
                "{}, error=\"invalid_token\", error_description=\"{description}\"",
                self.challenge.to_str().expect("challenge is ASCII")
            ))
            .expect("bearer error descriptions are static ASCII")
        } else {
            self.challenge.clone()
        };
        ApiError::authentication_required().header(header::WWW_AUTHENTICATE, challenge)
    }
}

fn valid_bearer(token: &str) -> bool {
    let significant = token.trim_end_matches('=');
    !significant.is_empty()
        && significant.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}
