use std::time::Duration;

use obsr_oidc::{Verifier, VerifyError};
use wiremock::{MockServer, ResponseTemplate};

use crate::support::{
    claims, config, ec_jwk, jwks_mock, jwks_response, mount_discovery, rsa_jwk, sign_ec, sign_rsa,
};

// Only advance the clock between HTTP requests. A frozen current-thread runtime
// would otherwise auto-advance the request timeout while wiremock handles I/O.
async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn refreshes_rotated_keys_once_and_throttles_unknown_ids() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    let claims = claims(&server.uri());
    let initial = jwks_mock(jwks_response(vec![rsa_jwk("original")]))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let original = sign_rsa("original", &claims);
    verifier.verify(&original).await.expect("original key");
    drop(initial);

    let rotated =
        jwks_mock(jwks_response(vec![ec_jwk("rotated")]).set_delay(Duration::from_millis(20)))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
    let current = sign_ec("rotated", &claims);
    assert_eq!(
        verifier
            .verify(&current)
            .await
            .expect_err("refresh cooldown"),
        VerifyError::UnknownKey
    );
    advance(30).await;
    let (first, second, third) = tokio::join!(
        verifier.verify(&current),
        verifier.verify(&current),
        verifier.verify(&current),
    );
    for verified in [first, second, third] {
        verified.expect("single refresh supplies rotated key to each verifier");
    }
    let unknown = sign_ec("unknown", &claims);
    for token in [&unknown, &original, &unknown] {
        assert_eq!(
            verifier
                .verify(token)
                .await
                .expect_err("key is absent from refreshed JWKS"),
            VerifyError::UnknownKey
        );
    }
    drop(rotated);
}

#[tokio::test]
async fn preserves_stale_keys_only_for_a_bounded_outage() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    let mut config = config(&server.uri());
    config.jwks_cache_ttl = Duration::from_secs(60);
    let verifier = Verifier::new(config).expect("valid verifier config");
    let claims = claims(&server.uri());
    let known = sign_rsa("known", &claims);
    let initial = jwks_mock(jwks_response(vec![rsa_jwk("known")]))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    verifier.verify(&known).await.expect("original key");
    drop(initial);

    jwks_mock(ResponseTemplate::new(503))
        .expect(2)
        .mount(&server)
        .await;
    advance(60).await;
    verifier
        .verify(&known)
        .await
        .expect("recent stale key remains usable during outage");
    let unknown = sign_rsa("unknown", &claims);
    assert_eq!(
        verifier
            .verify(&unknown)
            .await
            .expect_err("no cached key for unknown ID"),
        VerifyError::IdpUnavailable
    );
    advance(24 * 60 * 60).await;
    assert_eq!(
        verifier
            .verify(&known)
            .await
            .expect_err("stale key exceeds maximum age"),
        VerifyError::IdpUnavailable
    );
}

#[tokio::test]
async fn no_jwks_available_does_not_turn_outage_into_bad_credentials() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    jwks_mock(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    let jwt = sign_rsa("unavailable", &claims(&server.uri()));
    let (first, second) = tokio::join!(verifier.verify(&jwt), verifier.verify(&jwt));
    for result in [first, second] {
        let error = result.expect_err("no key means authentication is unavailable");
        assert_eq!(error, VerifyError::IdpUnavailable);
        assert!(error.is_unavailable());
    }
}
