use std::{sync::Arc, time::Duration};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use obsr_oidc::{RpError, VerifyError};
use serde_json::{Value, json};
use tokio::{sync::Notify, time::timeout};
use url::form_urlencoded;
use wiremock::{
    Mock, MockBuilder, MockServer, Request, ResponseTemplate,
    matchers::{header, method, path},
};

use super::{
    CALLBACK, CLIENT_ID, KID, NONCE, TOKEN, discovery, id_claims, party, provider_metadata,
};
use crate::support::{
    advance, claims, compact, jwks_mock, jwks_response, rsa_jwk, sign_rsa, unix_now,
};

fn token_post() -> MockBuilder {
    Mock::given(method("POST")).and(path(TOKEN))
}

fn token_response(id_token: Option<&str>) -> Value {
    let mut response = json!({
        "token_type": "bEaReR",
        "access_token": "test-access-token",
        "refresh_token": "test-refresh-token",
        "expires_in": 300,
    });
    if let Some(id_token) = id_token {
        response["id_token"] = json!(id_token);
    }
    response
}

fn form<const N: usize>(expected: [(&'static str, &'static str); N]) -> impl Fn(&Request) -> bool {
    move |request| {
        let actual: Vec<_> = form_urlencoded::parse(&request.body).collect();
        actual.len() == N
            && expected.iter().all(|(key, value)| {
                actual
                    .iter()
                    .any(|(k, v)| k.as_ref() == *key && v.as_ref() == *value)
            })
    }
}

#[tokio::test]
async fn code_exchange_posts_pkce_and_encoded_basic_credentials_and_shares_jwks() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(1)
        .mount(&server)
        .await;

    let mut identity = id_claims(&server.uri());
    identity["aud"] = json!([CLIENT_ID, "secondary-aud"]);
    identity["azp"] = json!(CLIENT_ID);
    let id_token = sign_rsa(KID, &identity);
    let access_token = sign_rsa(KID, &claims(&server.uri()));
    let mut body = token_response(Some(&id_token));
    body["access_token"] = json!(access_token);
    let basic = format!(
        "Basic {}",
        BASE64_STANDARD.encode("web%3A+client:+secret%2B%C3%BC%3A%2F+")
    );
    token_post()
        .and(header("authorization", basic))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(form([
            ("grant_type", "authorization_code"),
            ("code", "code+/="),
            ("redirect_uri", CALLBACK),
            ("code_verifier", "original-verifier"),
        ]))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    let (verifier, rp) = party(&server);
    let tokens = rp
        .exchange_code("code+/=", "original-verifier", NONCE)
        .await
        .expect("code exchange with valid ID token");
    let debug = format!("{tokens:?}");
    for credential in [&access_token, &id_token] {
        assert!(!debug.contains(credential.as_str()));
    }
    assert!(!debug.contains("test-refresh-token"));
    assert_eq!(tokens.access_token, access_token);
    assert_eq!(tokens.refresh_token.as_deref(), Some("test-refresh-token"));
    assert_eq!(tokens.expires_in, Some(300));
    let id = tokens
        .id_token
        .expect("ID token is required in code exchange");
    assert!(!format!("{id:?}").contains(id_token.as_str()));
    assert_eq!(id.raw, id_token);
    assert_eq!(id.subject, "alice-subject");
    assert_eq!(id.sid.as_deref(), Some("provider-session"));
    let bearer = verifier
        .verify(&tokens.access_token)
        .await
        .expect("access token");
    assert_eq!(bearer.subject, id.subject);
}

#[tokio::test]
async fn code_exchange_classifies_token_endpoint_failures() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let (_, rp) = party(&server);
    let mut oversized = token_response(Some(&sign_rsa(KID, &id_claims(&server.uri())))).to_string();
    oversized.extend(std::iter::repeat_n(' ', 1024 * 1024));
    for (response, expected) in [
        (
            ResponseTemplate::new(400).set_body_json(json!({
                "error": "invalid_grant",
                "error_description": "untrusted detail",
            })),
            RpError::InvalidGrant,
        ),
        (
            ResponseTemplate::new(401).set_body_json(json!({ "error": "invalid_client" })),
            RpError::Rejected("invalid_client".into()),
        ),
        (
            ResponseTemplate::new(200).set_body_raw(oversized, "application/json"),
            RpError::InvalidResponse,
        ),
        (ResponseTemplate::new(503), RpError::IdpUnavailable),
    ] {
        let mounted = token_post()
            .respond_with(response)
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let err = rp
            .exchange_code("code", "verifier", NONCE)
            .await
            .expect_err("token endpoint failure");
        assert_eq!(err, expected);
        assert!(!format!("{err:?}: {err}").contains("invalid_client"));
        drop(mounted);
    }
}

#[tokio::test]
async fn code_exchange_does_not_follow_token_endpoint_redirects() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let other = MockServer::start().await;
    Mock::given(path("/redirected"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&other)
        .await;
    token_post()
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/redirected", other.uri())),
        )
        .expect(1)
        .mount(&server)
        .await;
    let (_, rp) = party(&server);
    assert_eq!(
        rp.exchange_code("code", "verifier", NONCE)
            .await
            .expect_err("redirect is not a token response"),
        RpError::InvalidResponse
    );
}

#[tokio::test]
async fn token_endpoint_timeout_is_unavailability() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let requested = Arc::new(Notify::new());
    let responder = Arc::clone(&requested);
    token_post()
        .respond_with(move |_: &Request| {
            responder.notify_one();
            ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
        })
        .expect(1)
        .mount(&server)
        .await;
    let (_, rp) = party(&server);
    let advance_after_request = async {
        timeout(Duration::from_secs(2), requested.notified())
            .await
            .expect("request reaches the token endpoint before advancing time");
        advance(11).await;
    };
    let (result, ()) = tokio::join!(
        rp.exchange_code("code", "verifier", NONCE),
        advance_after_request
    );
    assert_eq!(
        result.expect_err("request deadline elapsed"),
        RpError::IdpUnavailable
    );
}

#[tokio::test]
async fn grant_requires_bearer_token_type_and_code_exchange_requires_an_id_token() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let (_, rp) = party(&server);
    let mut non_bearer = token_response(None);
    non_bearer["token_type"] = json!("DPoP");
    let mock = token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(non_bearer))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    assert_eq!(
        rp.refresh("refresh")
            .await
            .expect_err("non-Bearer access tokens are unsupported"),
        RpError::InvalidResponse
    );
    drop(mock);
    token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_response(None)))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        rp.exchange_code("code", "verifier", NONCE)
            .await
            .expect_err("code exchange must return an ID token"),
        RpError::InvalidResponse
    );
}

#[tokio::test]
async fn code_exchange_enforces_id_token_claims() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(1)
        .mount(&server)
        .await;
    let (_, rp) = party(&server);
    let now = unix_now();
    let issuer = server.uri();
    let invalid = RpError::InvalidIdToken;
    for (claim, value, expected) in [
        ("nonce", json!("unrelated-nonce"), RpError::NonceMismatch),
        ("nonce", Value::Null, RpError::NonceMismatch),
        (
            "aud",
            json!("obsr-api"),
            invalid(VerifyError::InvalidAudience),
        ),
        (
            "aud",
            json!([CLIENT_ID, "other"]),
            invalid(VerifyError::InvalidAudience),
        ),
        (
            "azp",
            json!("other-client"),
            invalid(VerifyError::InvalidAudience),
        ),
        (
            "iss",
            json!(format!("{issuer}/")),
            invalid(VerifyError::InvalidIssuer),
        ),
        ("exp", json!(now - 60), invalid(VerifyError::Expired)),
        ("iat", json!(now + 60), invalid(VerifyError::NotYetValid)),
        ("nbf", json!(now + 60), invalid(VerifyError::NotYetValid)),
        ("iat", Value::Null, invalid(VerifyError::InvalidClaims)),
        ("sub", json!(""), invalid(VerifyError::InvalidClaims)),
    ] {
        let mut identity = id_claims(&issuer);
        if value.is_null() {
            identity
                .as_object_mut()
                .expect("ID claims object")
                .remove(claim);
        } else {
            identity[claim] = value;
        }
        let raw = sign_rsa(KID, &identity);
        let mounted = token_post()
            .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&raw))))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let error = rp
            .exchange_code("code", "verifier", NONCE)
            .await
            .expect_err(claim);
        assert_eq!(error, expected, "unexpected error for {claim}");
        drop(mounted);
    }

    let input = compact(&json!({ "alg": "RS256", "kid": KID }), &id_claims(&issuer));
    let invalid_signature = format!("{input}.eA");
    token_post()
        .respond_with(
            ResponseTemplate::new(200).set_body_json(token_response(Some(&invalid_signature))),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        rp.exchange_code("code", "verifier", NONCE)
            .await
            .expect_err("invalid RS256 signature"),
        invalid(VerifyError::InvalidSignature)
    );
}

#[tokio::test]
async fn id_tokens_reject_unsupported_signature_algorithms_before_key_lookup() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(0)
        .mount(&server)
        .await;
    let (_, rp) = party(&server);
    for (algorithm, signature) in [("none", ""), ("HS256", "eA")] {
        let input = compact(
            &json!({ "alg": algorithm, "kid": KID }),
            &id_claims(&server.uri()),
        );
        let raw = format!("{input}.{signature}");
        let mounted = token_post()
            .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&raw))))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        assert_eq!(
            rp.exchange_code("code", "verifier", NONCE)
                .await
                .expect_err("only the shared asymmetric algorithm allowlist is trusted"),
            RpError::InvalidIdToken(VerifyError::UnsupportedAlgorithm)
        );
        drop(mounted);
    }
}

#[tokio::test]
async fn refresh_accepts_an_omitted_id_token_and_checks_one_if_returned() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(1)
        .mount(&server)
        .await;
    let (_, rp) = party(&server);
    let no_id = token_post()
        .and(form([
            ("grant_type", "refresh_token"),
            ("refresh_token", "old+refresh"),
        ]))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "refreshed-access-token",
            "token_type": "Bearer",
        })))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let response = rp
        .refresh("old+refresh")
        .await
        .expect("refresh without rotation");
    assert!(response.refresh_token().is_none());
    let tokens = rp
        .verify_refresh(response)
        .await
        .expect("verify refresh without an ID token");
    assert_eq!(tokens.access_token, "refreshed-access-token");
    assert!(tokens.id_token.is_none());
    assert!(tokens.refresh_token.is_none());
    assert!(tokens.expires_in.is_none());
    drop(no_id);

    let mut identity = id_claims(&server.uri());
    identity
        .as_object_mut()
        .expect("ID claims object")
        .remove("nonce");
    let invalid = sign_rsa(
        KID,
        &json!({
            "iss": server.uri(),
            "aud": CLIENT_ID,
            "sub": "",
            "iat": unix_now(),
            "exp": unix_now() + 600,
        }),
    );
    let invalid_id = token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&invalid))))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let response = rp
        .refresh("old+refresh")
        .await
        .expect("response shape is valid despite the empty subject");
    assert_eq!(
        rp.verify_refresh(response)
            .await
            .expect_err("empty subject"),
        RpError::InvalidIdToken(VerifyError::InvalidClaims)
    );
    drop(invalid_id);

    identity["sub"] = json!("refreshed-subject");
    let refreshed = sign_rsa(KID, &identity);
    token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&refreshed))))
        .expect(1)
        .mount(&server)
        .await;
    let response = rp
        .refresh("old+refresh")
        .await
        .expect("refresh with rotation");
    assert_eq!(response.refresh_token(), Some("test-refresh-token"));
    let debug = format!("{response:?}");
    for (field, secret) in [
        ("access token", "test-access-token"),
        ("refresh token", "test-refresh-token"),
        ("ID token", refreshed.as_str()),
    ] {
        assert!(!debug.contains(secret), "refresh Debug leaked the {field}");
    }
    let tokens = rp
        .verify_refresh(response)
        .await
        .expect("verify refresh with an ID token");
    assert_eq!(tokens.refresh_token.as_deref(), Some("test-refresh-token"));
    let id = tokens.id_token.expect("verified ID token without a nonce");
    // Session owners use this claim to reject a change relative to the authenticated subject.
    assert_eq!(id.subject, "refreshed-subject");
}

#[tokio::test]
async fn refresh_returns_rotated_token_even_when_signing_keys_are_unavailable() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let (verifier, rp) = party(&server);
    let initial_keys = jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let known = sign_rsa(KID, &claims(&server.uri()));
    verifier
        .verify(&known)
        .await
        .expect("cache the original key");
    drop(initial_keys);
    advance(30).await;

    let id = sign_rsa("rotated-key", &id_claims(&server.uri()));
    token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&id))))
        .expect(1)
        .mount(&server)
        .await;
    let keys_during_refresh = jwks_mock(ResponseTemplate::new(503))
        .expect(0)
        .mount_as_scoped(&server)
        .await;
    let response = rp
        .refresh("old+refresh")
        .await
        .expect("token endpoint success does not depend on signing keys");
    assert_eq!(response.refresh_token(), Some("test-refresh-token"));
    drop(keys_during_refresh);

    jwks_mock(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let error = rp
        .verify_refresh(response)
        .await
        .expect_err("the new signing key cannot be fetched");
    assert!(error.is_unavailable(), "verification error: {error:?}");
}

#[tokio::test]
async fn verify_refresh_does_not_use_another_verifiers_metadata() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let (_, rp) = party(&server);
    let other_server = MockServer::start().await;
    let (_, other_rp) = party(&other_server);
    jwks_mock(jwks_response(vec![rsa_jwk(KID)]))
        .expect(0)
        .mount(&server)
        .await;
    let id = sign_rsa(KID, &id_claims(&server.uri()));
    token_post()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_response(Some(&id))))
        .expect(1)
        .mount(&server)
        .await;

    let response = rp.refresh("old+refresh").await.expect("token response");
    assert_eq!(
        other_rp
            .verify_refresh(response)
            .await
            .expect_err("a verifier cannot use another issuer's keys"),
        RpError::InvalidResponse
    );
}
