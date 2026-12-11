//! Binary repository storage entry point (RFC-0001 §6; OBSR-10 and OBSR-18).

use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use obsr_storage_client::ShardDescription;
use obsr_storage_client::routes::SHARD_PATH;
use obsr_storage_client::server::auth::{CallerAuthenticator, ServiceCaller};

pub(super) fn router(auth: CallerAuthenticator, shard: ShardDescription) -> Router {
    Router::new()
        .route(
            SHARD_PATH,
            get(shard_info)
                .head(method_not_allowed)
                .fallback(method_not_allowed),
        )
        .layer(Extension(Arc::new(shard)))
        .with_state(auth)
}

async fn shard_info(
    _caller: ServiceCaller,
    Extension(shard): Extension<Arc<ShardDescription>>,
) -> Response {
    Json(shard.as_ref()).into_response()
}

async fn method_not_allowed() -> impl IntoResponse {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")])
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request};
    use obsr_proto::capability::CapabilityKeyring;
    use obsr_proto::dataplane::INVALID_TOKEN_CHALLENGE;
    use obsr_storage_client::server::auth::{AuthError, ServiceTokenVerifier, Verification};
    use obsr_storage_client::{ShardId, ShardKind};
    use tower::ServiceExt;

    use super::*;

    struct TestService;

    impl ServiceTokenVerifier for TestService {
        fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
            Box::pin(async move {
                match bearer {
                    "service-token" => Ok(()),
                    "unknown-service" => Err(AuthError::Forbidden),
                    _ => panic!("unexpected credential sent for service review"),
                }
            })
        }
    }

    #[tokio::test]
    async fn only_authorized_services_can_read_the_internal_shard_identity() {
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0])
            .expect("empty worker keyring");
        let shard = ShardDescription {
            kind: ShardKind::Repository,
            id: ShardId(42),
            name: "main".to_owned(),
        };
        let routes = router(CallerAuthenticator::new(keys, TestService), shard.clone());

        for (credential, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("Bearer obsrcap.v1.invalid"), StatusCode::UNAUTHORIZED),
            (Some("Bearer unknown-service"), StatusCode::FORBIDDEN),
            (Some("Bearer service-token"), StatusCode::OK),
        ] {
            let mut request = Request::get(SHARD_PATH);
            if let Some(credential) = credential {
                request = request.header(header::AUTHORIZATION, credential);
            }
            let response = routes
                .clone()
                .oneshot(request.body(Body::empty()).expect("shard request"))
                .await
                .expect("infallible router");
            assert_eq!(response.status(), expected, "{credential:?}");
            if expected == StatusCode::UNAUTHORIZED {
                assert_eq!(
                    response.headers()[header::WWW_AUTHENTICATE],
                    INVALID_TOKEN_CHALLENGE
                );
            }
            if expected == StatusCode::OK {
                let body = to_bytes(response.into_body(), 1024)
                    .await
                    .expect("bounded shard response");
                let identity: ShardDescription =
                    serde_json::from_slice(&body).expect("v1 shard identity");
                assert_eq!(identity, shard);
            }
        }

        for (method, path, expected) in [
            (
                Method::GET,
                "/repostore/main/v1/shard",
                StatusCode::NOT_FOUND,
            ),
            (Method::GET, "/livez", StatusCode::NOT_FOUND),
            (Method::HEAD, SHARD_PATH, StatusCode::METHOD_NOT_ALLOWED),
            (Method::PUT, SHARD_PATH, StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let response = routes
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer service-token")
                        .body(Body::empty())
                        .expect("storage request"),
                )
                .await
                .expect("infallible router");
            assert_eq!(response.status(), expected, "{path}");
        }
    }
}
