use std::{
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use obsr_oidc::{ConfigError, Verifier, VerifyError};
use tokio::{sync::Notify, time::timeout};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path},
};

use crate::support::{
    DISCOVERY, INTROSPECTION, advance, claims, config, discovery_mock, introspection_config,
    jwks_mock, jwks_response, metadata, metadata_with, mount_discovery, rsa_jwk, sign_rsa,
};

const MOVED_JWKS: &str = "/jwks-v2";

#[tokio::test]
async fn falls_back_on_404_and_410_using_rfc8414_path_and_caches_exact_issuer() {
    for status in [404, 410] {
        let server = MockServer::start().await;
        let exact = format!("{}/realms/obsr/", server.uri());
        Mock::given(method("GET"))
            .and(path("/realms/obsr/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-authorization-server/realms/obsr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata(&server, &exact)))
            .expect(1)
            .mount(&server)
            .await;
        let verifier =
            Verifier::new(config(exact.trim_end_matches('/'))).expect("valid verifier config");
        assert_eq!(verifier.cached_issuer(), None);
        assert_eq!(
            verifier
                .discovered_issuer()
                .await
                .expect("RFC 8414 fallback"),
            exact
        );
        assert_eq!(verifier.cached_issuer().as_deref(), Some(exact.as_str()));
        assert_eq!(
            verifier.discovered_issuer().await.expect("cached issuer"),
            exact
        );
    }
}

#[tokio::test]
async fn rejects_mismatched_issuer_or_missing_required_introspection_endpoint() {
    for mismatched_issuer in [true, false] {
        let server = MockServer::start().await;
        let mut document = metadata(&server, &server.uri());
        if mismatched_issuer {
            document["issuer"] = serde_json::json!(format!("{}/different", server.uri()));
        } else {
            document
                .as_object_mut()
                .expect("metadata object")
                .remove("introspection_endpoint");
        }
        let invalid = discovery_mock(ResponseTemplate::new(200).set_body_json(document), 1)
            .mount_as_scoped(&server)
            .await;
        let mut config = config(&server.uri());
        config.introspection = Some(introspection_config());
        let verifier = Verifier::new(config).expect("valid verifier config");
        let expected = if mismatched_issuer {
            VerifyError::DiscoveryIssuerMismatch
        } else {
            VerifyError::InvalidMetadata
        };
        assert_eq!(
            verifier
                .discovered_issuer()
                .await
                .expect_err("invalid metadata"),
            expected
        );
        assert_eq!(verifier.cached_issuer(), None);
        drop(invalid);

        mount_discovery(&server).await;
        assert_eq!(
            verifier
                .discovered_issuer()
                .await
                .expect("retry first discovery immediately after failure"),
            server.uri()
        );
    }
}

#[tokio::test]
async fn rejects_redirects_and_never_uses_fallback_for_non_404_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .respond_with(ResponseTemplate::new(302).append_header("location", "/other"))
        .expect(1)
        .mount(&server)
        .await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    assert_eq!(
        verifier
            .discovered_issuer()
            .await
            .expect_err("discovery must not follow redirects"),
        VerifyError::IdpUnavailable
    );
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("record requests")
            .len(),
        1,
        "neither redirect nor RFC 8414 fallback is appropriate"
    );
}

#[tokio::test]
async fn rejects_metadata_larger_than_one_mebibyte_even_if_json_is_valid() {
    let server = MockServer::start().await;
    let mut document = metadata(&server, &server.uri()).to_string();
    document.extend(std::iter::repeat_n(' ', 1024 * 1024));
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .respond_with(ResponseTemplate::new(200).set_body_string(document))
        .expect(1)
        .mount(&server)
        .await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    assert_eq!(
        verifier
            .discovered_issuer()
            .await
            .expect_err("oversize metadata"),
        VerifyError::IdpUnavailable
    );
}

#[tokio::test]
async fn rediscovers_moved_jwks_uri_after_endpoint_failure() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let initial = discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &issuer)),
        1,
    )
    .mount_as_scoped(&server)
    .await;
    let original_keys = jwks_mock(jwks_response(vec![rsa_jwk("original")]))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let verifier = Verifier::new(config(&issuer)).expect("valid verifier config");
    let claims = claims(&issuer);
    verifier
        .verify(&sign_rsa("original", &claims))
        .await
        .expect("initial signing key");
    drop(original_keys);
    drop(initial);

    discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata_with(
            &server,
            &issuer,
            MOVED_JWKS,
            INTROSPECTION,
        )),
        1,
    )
    .mount(&server)
    .await;
    jwks_mock(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(MOVED_JWKS))
        .respond_with(jwks_response(vec![rsa_jwk("rotated")]))
        .expect(1)
        .mount(&server)
        .await;
    let rotated = sign_rsa("rotated", &claims);
    advance(30).await; // The JWKS cooldown has elapsed, but discovery is still fresh.
    assert_eq!(
        verifier
            .verify(&rotated)
            .await
            .expect_err("old JWKS is gone"),
        VerifyError::IdpUnavailable
    );

    advance(30).await; // Allow the next JWKS fetch, still before the discovery TTL.
    verifier
        .verify(&rotated)
        .await
        .expect("retry uses the replacement JWKS endpoint");
}

#[tokio::test]
async fn ttl_rediscovers_even_if_old_jwks_uri_keeps_serving() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let initial = discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &issuer)),
        1,
    )
    .mount_as_scoped(&server)
    .await;
    jwks_mock(jwks_response(vec![rsa_jwk("original")]))
        .expect(2)
        .mount(&server)
        .await;
    let mut config = config(&issuer);
    config.jwks_cache_ttl = Duration::from_secs(60);
    let verifier = Verifier::new(config).expect("valid verifier config");
    let claims = claims(&issuer);
    verifier
        .verify(&sign_rsa("original", &claims))
        .await
        .expect("initial signing key");
    drop(initial);

    discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata_with(
            &server,
            &issuer,
            MOVED_JWKS,
            INTROSPECTION,
        )),
        1,
    )
    .mount(&server)
    .await;
    Mock::given(method("GET"))
        .and(path(MOVED_JWKS))
        .respond_with(jwks_response(vec![rsa_jwk("rotated")]))
        .expect(1)
        .mount(&server)
        .await;
    let rotated = sign_rsa("rotated", &claims);
    advance(30).await;
    assert_eq!(
        verifier
            .verify(&rotated)
            .await
            .expect_err("fresh discovery still points to the old JWKS"),
        VerifyError::UnknownKey
    );

    advance(30).await;
    verifier
        .verify(&rotated)
        .await
        .expect("metadata TTL expires even when the old endpoint is healthy");
}

#[tokio::test]
async fn failed_rediscovery_keeps_previous_metadata() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let initial = discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &issuer)),
        1,
    )
    .mount_as_scoped(&server)
    .await;
    jwks_mock(jwks_response(vec![rsa_jwk("original")]))
        .expect(4)
        .mount(&server)
        .await;
    let mut config = config(&issuer);
    config.jwks_cache_ttl = Duration::from_secs(30);
    let verifier = Verifier::new(config).expect("valid verifier config");
    let original = sign_rsa("original", &claims(&issuer));
    verifier
        .verify(&original)
        .await
        .expect("initial signing key");
    drop(initial);

    let wrong_issuer = metadata_with(
        &server,
        &format!("{issuer}/different"),
        MOVED_JWKS,
        INTROSPECTION,
    );
    let mut missing_jwks = metadata(&server, &issuer);
    missing_jwks
        .as_object_mut()
        .expect("metadata object")
        .remove("jwks_uri");
    for (case, response) in [
        ("503", ResponseTemplate::new(503)),
        (
            "wrong issuer",
            ResponseTemplate::new(200).set_body_json(wrong_issuer),
        ),
        (
            "missing JWKS URI",
            ResponseTemplate::new(200).set_body_json(missing_jwks),
        ),
    ] {
        let refresh = discovery_mock(response, 1).mount_as_scoped(&server).await;
        advance(30).await;
        let token = verifier
            .verify(&original)
            .await
            .unwrap_or_else(|error| panic!("{case}: previous JWKS must stay usable: {error}"));
        assert_eq!(token.issuer, issuer, "{case}");
        assert_eq!(verifier.cached_issuer().as_deref(), Some(issuer.as_str()));
        drop(refresh);
    }
}

#[tokio::test]
async fn concurrent_callers_use_stale_metadata_during_refresh_and_cooldown() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let initial = discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &issuer)),
        1,
    )
    .mount_as_scoped(&server)
    .await;
    let mut config = config(&issuer);
    config.jwks_cache_ttl = Duration::from_secs(30);
    let verifier = Verifier::new(config).expect("valid verifier config");
    verifier
        .discovered_issuer()
        .await
        .expect("initial discovery");
    drop(initial);

    let requested = Arc::new(Notify::new());
    let on_request = Arc::clone(&requested);
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let refresh = discovery_mock(
        move |_: &Request| {
            on_request.notify_one();
            // The observers drop the sender only after they return or time out.
            let _ = gate.lock().expect("discovery response gate").recv();
            ResponseTemplate::new(503)
        },
        1,
    )
    .mount_as_scoped(&server)
    .await;
    advance(30).await;

    let observe = {
        let verifier = &verifier;
        async move {
            let observed = timeout(Duration::from_secs(2), async {
                requested.notified().await;
                tokio::join!(verifier.discovered_issuer(), verifier.discovered_issuer())
            })
            .await;
            drop(release);
            observed
        }
    };
    let (leader, observers) = tokio::join!(verifier.discovered_issuer(), observe);
    let (second, third) =
        observers.expect("other callers must finish before the response gate opens");
    for result in [leader, second, third, verifier.discovered_issuer().await] {
        assert_eq!(result.expect("use the last valid issuer"), issuer);
    }
    drop(refresh);

    let updated_issuer = format!("{issuer}/");
    discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &updated_issuer)),
        1,
    )
    .mount(&server)
    .await;
    advance(30).await;
    assert_eq!(
        verifier
            .discovered_issuer()
            .await
            .expect("discovery retries after the cooldown"),
        updated_issuer
    );
}

#[test]
fn plaintext_issuer_needs_explicit_opt_in() {
    let mut config = config("http://localhost:8080");
    config.insecure_allow_http_issuer = false;
    assert!(matches!(Verifier::new(config), Err(ConfigError::Issuer)));
}
