use std::collections::HashSet;
use std::fmt;

use obsr_config::components::SignerSettings;
use obsr_storage_client::ServiceToken;
use obsr_storage_client::server::{
    auth::ServiceTokenVerifier,
    grpc_auth::{AuthPolicy, ServiceAuth, ServiceAuthLayer},
    token_review::{TokenReviewOptions, TokenReviewVerifier},
};
use tonic::Status;
use tower::Layer;

use crate::SignerSetupError;

/// Authorizes each signing or key management RPC through Kubernetes TokenReview.
#[derive(Debug, Clone)]
pub struct SignerAuthLayer(ServiceAuthLayer<Policies>);

/// Method-specific verifier selection for the signer.
pub struct Policies {
    signing: Box<dyn ServiceTokenVerifier>,
    pesign: Option<Box<dyn ServiceTokenVerifier>>,
    administration: Option<Box<dyn ServiceTokenVerifier>>,
}

impl fmt::Debug for Policies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policies").finish_non_exhaustive()
    }
}

impl SignerAuthLayer {
    /// Loads Kubernetes trust roots and checks that the reviewer credential is readable.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured reviewer or trust roots cannot be loaded.
    pub async fn from_settings(settings: &SignerSettings) -> Result<Self, SignerSetupError> {
        let auth = &settings.service_auth;
        let review = &auth.token_review;
        ServiceToken::new(&review.token_file)
            .authorization()
            .await?;
        let options = |accounts: &[String]| {
            TokenReviewOptions::new(
                review.api_server.clone(),
                review.ca_file.clone(),
                review.token_file.clone(),
                auth.audience.clone(),
                accounts.iter().cloned().collect::<HashSet<_>>(),
                auth.cache_ttl.as_std(),
            )
        };
        let signing = TokenReviewVerifier::new(options(&auth.allowed_service_accounts)).await?;
        let pesign = if let Some(account) = &auth.pesign_service_account {
            let verifier = TokenReviewVerifier::new(options(std::slice::from_ref(account))).await?;
            Some(Box::new(verifier) as Box<dyn ServiceTokenVerifier>)
        } else {
            None
        };
        let administration = if settings.key_admin_service_accounts.is_empty() {
            None
        } else {
            let verifier =
                TokenReviewVerifier::new(options(&settings.key_admin_service_accounts)).await?;
            Some(Box::new(verifier) as Box<dyn ServiceTokenVerifier>)
        };
        Ok(Self(ServiceAuthLayer::new(Policies {
            signing: Box::new(signing),
            pesign,
            administration,
        })))
    }
}

impl AuthPolicy for Policies {
    fn verifier(&self, path: &str) -> Result<&dyn ServiceTokenVerifier, Status> {
        match path {
            "/obsr.sign.v1.SignService/PrepareSignature"
            | "/obsr.sign.v1.SignService/SignDigest"
            | "/obsr.sign.v1.SignService/SignApkV2Digest" => Ok(self.signing.as_ref()),
            "/obsr.sign.v1.SignService/SignPesignDigests" => self
                .pesign
                .as_deref()
                .ok_or_else(|| Status::permission_denied("pesign signing is not allowed")),
            "/obsr.sign.v1.SignService/CreateKey"
            | "/obsr.sign.v1.SignService/ExtendKey"
            | "/obsr.sign.v1.SignService/DeleteKey" => self
                .administration
                .as_deref()
                .ok_or_else(|| Status::permission_denied("key administration is not allowed")),
            _ => Err(Status::unimplemented("unknown signer method")),
        }
    }
}

impl<S> Layer<S> for SignerAuthLayer {
    type Service = ServiceAuth<S, Policies>;

    fn layer(&self, inner: S) -> Self::Service {
        self.0.layer(inner)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use obsr_storage_client::server::auth::{AuthError, Verification};
    use tonic::codegen::http::{HeaderValue, Request, Response, header::AUTHORIZATION};
    use tonic::{Code, body::Body};
    use tower::{ServiceExt as _, service_fn};

    use super::*;

    struct Allow(&'static str);

    impl ServiceTokenVerifier for Allow {
        fn verify<'a>(&'a self, token: &'a str) -> Verification<'a> {
            Box::pin(async move {
                match token {
                    "review-down" => Err(AuthError::Unavailable),
                    "invalid" => Err(AuthError::InvalidToken),
                    token if token == self.0 => Ok(()),
                    _ => Err(AuthError::Forbidden),
                }
            })
        }
    }

    async fn rpc(policy: &SignerAuthLayer, method: &str, auth: &[&'static str]) -> Code {
        let mut request = Request::builder()
            .uri(format!("/obsr.sign.v1.SignService/{method}"))
            .body(Body::empty())
            .expect("test URI");
        for value in auth {
            request
                .headers_mut()
                .append(AUTHORIZATION, HeaderValue::from_static(value));
        }
        let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(Body::empty())) });
        let result = policy
            .layer(service)
            .oneshot(request)
            .await
            .expect("middleware response");
        result
            .headers()
            .get("grpc-status")
            .map_or(Code::Ok, |header| Code::from_bytes(header.as_bytes()))
    }

    #[tokio::test]
    async fn rpc_permissions_do_not_grant_each_other() {
        let policy = SignerAuthLayer(ServiceAuthLayer::new(Policies {
            signing: Box::new(Allow("signer")),
            pesign: Some(Box::new(Allow("pesign"))),
            administration: Some(Box::new(Allow("admin"))),
        }));
        for method in ["PrepareSignature", "SignDigest", "SignApkV2Digest"] {
            assert_eq!(rpc(&policy, method, &["Bearer signer"]).await, Code::Ok);
            assert_eq!(
                rpc(&policy, method, &["Bearer admin"]).await,
                Code::PermissionDenied
            );
            assert_eq!(
                rpc(&policy, method, &["Bearer pesign"]).await,
                Code::PermissionDenied
            );
        }
        assert_eq!(
            rpc(&policy, "SignApkV2Digest", &["Bearer worker"]).await,
            Code::PermissionDenied
        );
        for method in ["CreateKey", "ExtendKey", "DeleteKey"] {
            assert_eq!(rpc(&policy, method, &["Bearer admin"]).await, Code::Ok);
            assert_eq!(
                rpc(&policy, method, &["Bearer signer"]).await,
                Code::PermissionDenied
            );
            assert_eq!(
                rpc(&policy, method, &["Bearer pesign"]).await,
                Code::PermissionDenied
            );
        }
        let method = "SignPesignDigests";
        assert_eq!(rpc(&policy, method, &["Bearer pesign"]).await, Code::Ok);
        for bearer in [
            "Bearer signer",
            "Bearer admin",
            "Bearer worker",
            "Bearer pesign-extra",
        ] {
            assert_eq!(
                rpc(&policy, method, &[bearer]).await,
                Code::PermissionDenied
            );
        }
        assert_eq!(rpc(&policy, method, &[]).await, Code::Unauthenticated);
        assert_eq!(
            rpc(&policy, method, &["Bearer review-down"]).await,
            Code::Unavailable
        );
    }

    #[tokio::test]
    async fn missing_invalid_or_ambiguous_tokens_and_unavailable_reviews_fail_closed() {
        let policy = SignerAuthLayer(ServiceAuthLayer::new(Policies {
            signing: Box::new(Allow("signer")),
            pesign: None,
            administration: None,
        }));
        for headers in [
            &[][..],
            &["Basic signer"],
            &["Bearer invalid"],
            &["Bearer obsrcap.worker"],
            &["Bearer signer", "Bearer signer"],
        ] {
            for method in ["SignDigest", "SignApkV2Digest"] {
                assert_eq!(rpc(&policy, method, headers).await, Code::Unauthenticated);
            }
        }
        assert_eq!(
            rpc(&policy, "SignDigest", &["Bearer review-down"]).await,
            Code::Unavailable
        );
        for method in ["CreateKey", "ExtendKey", "DeleteKey"] {
            assert_eq!(
                rpc(&policy, method, &["Bearer signer"]).await,
                Code::PermissionDenied
            );
        }
        assert_eq!(
            rpc(&policy, "SignPesignDigests", &["Bearer signer"]).await,
            Code::PermissionDenied
        );
        assert_eq!(
            rpc(&policy, "FutureMethod", &["Bearer signer"]).await,
            Code::Unimplemented
        );
    }
}
