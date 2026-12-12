//! Worker authentication against the configured OpenID Connect issuer.

use std::time::UNIX_EPOCH;

use anyhow::ensure;
use obsr_config::components::DispatcherConfig;
use obsr_oidc::{IntrospectionConfig, Verifier, VerifierConfig};
use serde_json::Value;
use time::OffsetDateTime;
use tonic::{Status, metadata::MetadataMap};

/// The authenticated worker subject and the end of its credential lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Subject whose worker registration may be used.
    pub subject: String,
    /// Credential expiry before any clock-skew allowance.
    pub expires_at: OffsetDateTime,
}

/// Authenticates the caller of a worker RPC.
#[tonic::async_trait]
pub trait Authenticator: Send + Sync {
    /// Verifies the caller's credential and authorizes its worker role.
    ///
    /// # Errors
    ///
    /// Returns a gRPC authentication or authorization failure for rejected callers,
    /// or `UNAVAILABLE` if the identity provider cannot verify the credential.
    async fn authenticate(&self, metadata: &MetadataMap) -> Result<Identity, Status>;
}

/// Authenticates bearer credentials from a single configured issuer.
#[derive(Debug)]
pub struct Oidc {
    verifier: Verifier,
    roles_claim: String,
    worker_role: String,
}

impl Oidc {
    /// Builds the verifier from dispatcher OIDC configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid verifier configuration or role selector.
    pub async fn new(config: &DispatcherConfig) -> anyhow::Result<Self> {
        let config = &config.oidc;
        ensure!(
            config.roles_claim.split('.').all(|part| !part.is_empty()),
            "oidc.roles_claim must be a nonempty dot-separated claim path"
        );
        ensure!(
            !config.worker_role.is_empty(),
            "oidc.worker_role must not be empty"
        );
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
            roles_claim: config.roles_claim.clone(),
            worker_role: config.worker_role.clone(),
        })
    }
}

#[tonic::async_trait]
impl Authenticator for Oidc {
    async fn authenticate(&self, metadata: &MetadataMap) -> Result<Identity, Status> {
        let rejected = || Status::unauthenticated("valid worker bearer token required");
        let raw = metadata_value(metadata, "authorization")
            .and_then(bearer)
            .ok_or_else(rejected)?;
        let token = self.verifier.verify(raw).await.map_err(|error| {
            if error.is_unavailable() {
                tracing::warn!(error = %error, "worker bearer verification failed");
                Status::unavailable("identity provider unavailable")
            } else {
                rejected()
            }
        })?;
        let expires_at = token
            .expires_at
            .and_then(|expiration| expiration.duration_since(UNIX_EPOCH).ok())
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
            .ok_or_else(rejected)?;
        if !has_role(&token.claims, &self.roles_claim, &self.worker_role) {
            return Err(Status::permission_denied("worker role required"));
        }
        Ok(Identity {
            subject: token.subject,
            expires_at,
        })
    }
}

pub(crate) fn metadata_value<'map>(metadata: &'map MetadataMap, name: &str) -> Option<&'map str> {
    let values = metadata.get_all(name);
    let mut values = values.iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    let significant = token.trim_end_matches('=');
    (scheme.eq_ignore_ascii_case("bearer")
        && !significant.is_empty()
        && significant.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        }))
    .then_some(token)
}

fn has_role(claims: &Value, path: &str, role: &str) -> bool {
    match path
        .split('.')
        .try_fold(claims, |value, part| value.get(part))
    {
        Some(Value::Array(roles)) => {
            roles.iter().all(Value::is_string)
                && roles.iter().any(|value| value.as_str() == Some(role))
        }
        Some(Value::String(roles)) => roles.split(' ').any(|value| value == role),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;
    use tonic::{Code, metadata::MetadataValue};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    async fn mock_oidc(server: &MockServer) -> Oidc {
        let issuer = format!("{}/realm/", server.uri());
        Mock::given(method("GET"))
            .and(path("/realm/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "jwks_uri": format!("{}/jwks", server.uri()),
                "introspection_endpoint": format!("{}/introspect", server.uri()),
            })))
            .expect(1)
            .mount(server)
            .await;

        let config: DispatcherConfig = serde_json::from_value(json!({
            "database": { "url": "postgres://unused@localhost/unused" },
            "redis": { "url": "redis://localhost:6379" },
            "oidc": {
                "issuer": issuer,
                "insecure_allow_http_issuer": true,
                "audiences": ["worker-gateway"],
                "clock_skew": "0s",
                "jwks_cache_ttl": "10m",
                "roles_claim": "realm_access.roles",
                "worker_role": "builder",
                "introspection": {
                    "client_id": "gateway",
                    "client_secret": "local-test-credential",
                },
            },
            "dispatcher": {
                "listen": "127.0.0.1:0",
                "capability": {
                    "signing_kid": "unused",
                    "signing_key": "unused",
                    "verification_keys": [],
                },
            },
        }))
        .expect("deserialize dispatcher fixture");
        Oidc::new(&config).await.expect("configure fake IdP")
    }

    #[tokio::test]
    async fn oidc_requires_a_verified_bearer_with_a_worker_role_and_expiry() {
        let server = MockServer::start().await;
        let oidc = mock_oidc(&server).await;
        let mut metadata = MetadataMap::new();
        let error = oidc
            .authenticate(&metadata)
            .await
            .expect_err("missing bearer");
        assert_eq!(error.code(), Code::Unauthenticated);
        metadata.insert("authorization", MetadataValue::from_static("Basic fixture"));
        let error = oidc.authenticate(&metadata).await.expect_err("not Bearer");
        assert_eq!(error.code(), Code::Unauthenticated);

        let expiry = OffsetDateTime::now_utc().unix_timestamp() + 300;
        for (credential, response, expected) in [
            ("array", json!({"roles": ["observer", "builder"]}), Code::Ok),
            ("string", json!({"roles": "observer  builder"}), Code::Ok),
            ("missing", json!({}), Code::PermissionDenied),
            (
                "similar",
                json!({"roles": "observer builder-admin"}),
                Code::PermissionDenied,
            ),
            (
                "malformed",
                json!({"roles": ["builder", true]}),
                Code::PermissionDenied,
            ),
            (
                "inactive",
                json!({"roles": "builder"}),
                Code::Unauthenticated,
            ),
            (
                "other-audience",
                json!({"roles": "builder"}),
                Code::Unauthenticated,
            ),
            (
                "no-expiry",
                json!({"roles": "builder"}),
                Code::Unauthenticated,
            ),
        ] {
            let mut body = json!({
                "active": credential != "inactive",
                "sub": "worker-pool",
                "aud": ["worker-gateway"],
                "realm_access": response,
            });
            if credential != "no-expiry" {
                body["exp"] = json!(expiry);
            }
            if credential == "other-audience" {
                body["aud"] = json!("other-service");
            }
            Mock::given(method("POST"))
                .and(path("/introspect"))
                .and(body_string_contains(format!("token={credential}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            metadata.insert(
                "authorization",
                format!("bEaReR {credential}")
                    .parse()
                    .expect("valid metadata"),
            );
            let result = oidc.authenticate(&metadata).await;
            if expected == Code::Ok {
                let identity = result.expect("allow verified worker");
                assert_eq!(identity.subject, "worker-pool");
                assert_eq!(identity.expires_at.unix_timestamp(), expiry);
            } else {
                assert_eq!(
                    result.expect_err("reject credential").code(),
                    expected,
                    "{credential}"
                );
            }
        }

        metadata.append("authorization", MetadataValue::from_static("Bearer array"));
        let error = oidc
            .authenticate(&metadata)
            .await
            .expect_err("ambiguous bearer");
        assert_eq!(error.code(), Code::Unauthenticated);
    }

    #[tokio::test]
    async fn oidc_reports_an_introspection_outage_as_unavailable() {
        let server = MockServer::start().await;
        let oidc = mock_oidc(&server).await;
        Mock::given(method("POST"))
            .and(path("/introspect"))
            .and(body_string_contains("token=outage-fixture"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let mut metadata = MetadataMap::new();
        metadata.insert(
            "authorization",
            MetadataValue::from_static("Bearer outage-fixture"),
        );
        let error = oidc
            .authenticate(&metadata)
            .await
            .expect_err("fail closed during an introspection outage");
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(error.message(), "identity provider unavailable");
    }
}
