use std::collections::HashMap;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_oidc::RpError;
use serde_json::json;
use sha2::{Digest, Sha256};
use wiremock::MockServer;

use super::{
    AUTHORIZATION, CALLBACK, CLIENT_ID, KID, LOGOUT, LOGOUT_REDIRECT, NONCE, discovery, party,
    provider_metadata,
};
use crate::support;

#[tokio::test]
async fn authorization_url_carries_fresh_proof_values_and_s256_challenge() {
    let server = MockServer::start().await;
    let mut document = provider_metadata(&server);
    document["code_challenge_methods_supported"] = json!(["plain", "S256"]);
    discovery(document).mount(&server).await;
    let (_, rp) = party(&server);

    let request = rp
        .authorization_request()
        .await
        .expect("authorization request");
    assert_eq!(request.url.path(), AUTHORIZATION);
    let params: HashMap<_, _> = request.url.query_pairs().collect();
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(request.pkce_verifier.as_bytes()));
    let expected = [
        ("tenant", "obsr"),
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", CALLBACK),
        ("scope", "openid profile email"),
        ("state", request.state.as_str()),
        ("nonce", request.nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    assert_eq!(params.len(), expected.len());
    for (name, value) in expected {
        assert_eq!(params[name], value, "unexpected {name} parameter");
    }
    let debug = format!("{request:?}");
    for proof in [&request.state, &request.nonce, &request.pkce_verifier] {
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(proof)
            .expect("base64url proof");
        assert_eq!(bytes.len(), 32);
        assert!(!debug.contains(proof.as_str()));
    }
    assert_ne!(request.state, request.nonce);
    assert_ne!(request.state, request.pkce_verifier);
    assert_ne!(request.nonce, request.pkce_verifier);
    let next = rp
        .authorization_request()
        .await
        .expect("next authorization request");
    assert_ne!(request.state, next.state);
    assert_ne!(request.nonce, next.nonce);
    assert_ne!(request.pkce_verifier, next.pkce_verifier);
}

#[tokio::test]
async fn authorization_requires_a_usable_endpoint_and_advertised_s256() {
    let server = MockServer::start().await;
    for (field, value) in [
        ("authorization_endpoint", serde_json::Value::Null),
        (
            "authorization_endpoint",
            json!("ftp://provider.example/authorize"),
        ),
        ("code_challenge_methods_supported", json!(["plain"])),
    ] {
        let mut document = provider_metadata(&server);
        document[field] = value;
        let mounted = discovery(document).mount_as_scoped(&server).await;
        let (_, rp) = party(&server);
        let error = rp.authorization_request().await.expect_err(field);
        assert_eq!(
            error,
            RpError::InvalidMetadata,
            "unexpected error for {field}"
        );
        assert!(error.is_unavailable());
        drop(mounted);
    }
    discovery(provider_metadata(&server)).mount(&server).await;
    let (_, rp) = party(&server);
    let request = rp
        .authorization_request()
        .await
        .expect("the PKCE capability list is optional");
    assert!(
        request
            .url
            .query_pairs()
            .any(|(name, value)| { name == "code_challenge_method" && value == "S256" }),
        "an omitted capability list must not disable S256"
    );
}

#[tokio::test]
async fn logout_url_includes_the_registered_redirect_and_optional_hint() {
    let server = MockServer::start().await;
    discovery(provider_metadata(&server)).mount(&server).await;
    let (_, rp) = party(&server);

    let url = rp
        .end_session_url(Some("id+token"))
        .await
        .expect("valid provider metadata")
        .expect("advertised logout endpoint");
    assert_eq!(url.path(), LOGOUT);
    let params: HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(params["client_id"], CLIENT_ID);
    assert_eq!(params["post_logout_redirect_uri"], LOGOUT_REDIRECT);
    assert_eq!(params["id_token_hint"], "id+token");
    let without_hint = rp
        .end_session_url(None)
        .await
        .expect("valid provider metadata")
        .expect("logout without an ID token hint");
    assert!(
        without_hint
            .query_pairs()
            .all(|(name, _)| name != "id_token_hint"),
        "no empty hint should be sent"
    );
}

#[tokio::test]
async fn bearer_only_discovery_does_not_require_rp_endpoints() {
    let server = MockServer::start().await;
    support::mount_discovery(&server).await;
    support::jwks_mock(support::jwks_response(vec![support::rsa_jwk(KID)]))
        .expect(1)
        .mount(&server)
        .await;
    let (verifier, rp) = party(&server);
    assert_eq!(
        rp.exchange_code("code", "verifier", NONCE)
            .await
            .expect_err("no advertised token endpoint"),
        RpError::InvalidMetadata
    );
    assert_eq!(
        rp.end_session_url(Some("id-token"))
            .await
            .expect("missing logout endpoint permits local logout"),
        None
    );
    let bearer = support::sign_rsa(KID, &support::claims(&server.uri()));
    let verified = verifier
        .verify(&bearer)
        .await
        .expect("bearer remains usable");
    assert_eq!(verified.subject, "alice-subject");
}
