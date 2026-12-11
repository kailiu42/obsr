use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use moka::future::Cache;
use obsr_config::sections::ApiOidcConfig;
use obsr_db::config::{ConfigurationRepository, PgConfiguration};
use obsr_oidc::{IntrospectionConfig, Verifier, VerifierConfig};
use sqlx::PgPool;
use std::time::Duration;

use super::{AuthPolicy, Principal, identity::Identity};
use crate::error::ApiError;

pub(crate) struct Bearer {
    pub(crate) verifier: Verifier,
    identity: Identity,
    anonymous: Cache<(), bool>,
    challenge: HeaderValue,
}

impl Bearer {
    pub(crate) fn new(
        config: &ApiOidcConfig,
        pool: PgPool,
        metadata_url: &url::Url,
    ) -> anyhow::Result<Self> {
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
            verifier,
            identity: Identity::new(pool, config),
            anonymous: Cache::builder()
                .max_capacity(1)
                .time_to_live(Duration::from_secs(30))
                .build(),
            challenge,
        })
    }

    pub(crate) async fn authenticate(
        &self,
        policy: AuthPolicy,
        headers: &HeaderMap,
        pool: &PgPool,
    ) -> Result<Principal, ApiError> {
        if policy == AuthPolicy::Public {
            return Ok(Principal::Anonymous);
        }

        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            if policy == AuthPolicy::AnonymousIfAllowed && self.anonymous_allowed(pool).await? {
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
        let token = self.verifier.verify(token).await.map_err(|error| {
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

    async fn anonymous_allowed(&self, pool: &PgPool) -> Result<bool, ApiError> {
        self.anonymous
            .try_get_with((), async {
                let mut connection = pool.acquire().await.map_err(anyhow::Error::from)?;
                let config = PgConfiguration.get(&mut connection).await?;
                Ok::<_, anyhow::Error>(config.anonymous)
            })
            .await
            .map_err(ApiError::internal)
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
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Authentication required",
        )
        .header(header::WWW_AUTHENTICATE, challenge)
    }
}

fn valid_bearer(token: &str) -> bool {
    let significant = token.trim_end_matches('=');
    !significant.is_empty()
        && significant.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}
