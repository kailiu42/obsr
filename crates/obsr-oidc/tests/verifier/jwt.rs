use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use obsr_oidc::{TokenSource, Verifier, VerifyError};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use crate::support::{
    INTROSPECTION, claims, compact, config, ec_jwk, introspection_config, jwks_mock, jwks_response,
    mount_discovery, rsa_jwk, sign_ec, sign_rsa, unix_now,
};

#[tokio::test]
async fn authenticates_rsa_and_ec_and_preserves_verified_claims() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk("rsa"), ec_jwk("ec")]))
        .expect(1)
        .mount(&server)
        .await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    let mut claims = claims(&server.uri());
    let rsa = verifier
        .verify(&sign_rsa("rsa", &claims))
        .await
        .expect("valid RS256 JWT");
    assert_eq!(rsa.issuer, server.uri());
    assert_eq!(rsa.subject, "alice-subject");
    assert_eq!(rsa.audiences, ["other-api", "obsr-api"]);
    assert_eq!(rsa.client_id.as_deref(), Some("interactive-client"));
    assert_eq!(rsa.scopes, ["read", "write"]);
    assert_eq!(rsa.source, TokenSource::Jwt);
    assert_eq!(rsa.claims, claims);
    assert!(!format!("{rsa:?}").contains("developers"));

    claims["client_id"] = json!("explicit-client");
    let ec = verifier
        .verify(&sign_ec("ec", &claims))
        .await
        .expect("valid ES256 JWT");
    assert_eq!(ec.client_id.as_deref(), Some("explicit-client"));
}

#[tokio::test]
async fn rejects_invalid_signatures_and_claims_without_introspection() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    jwks_mock(jwks_response(vec![rsa_jwk("rsa")]))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(INTROSPECTION))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "sub": "should-never-be-used",
        })))
        .expect(0)
        .mount(&server)
        .await;
    let mut config = config(&format!("{}/", server.uri()));
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    let valid = claims(&server.uri());
    let signed = sign_rsa("rsa", &valid);
    let (_, signature) = signed.rsplit_once('.').expect("compact JWT");
    let tampered = compact(
        &json!({ "alg": "RS256", "kid": "rsa" }),
        &json!({ "sub": "changed" }),
    );
    assert_eq!(
        verifier
            .verify(&format!("{tampered}.{signature}"))
            .await
            .expect_err("altered payload must not authenticate"),
        VerifyError::InvalidSignature
    );
    let now = unix_now();
    for (name, value, expected) in [
        ("exp", json!(now - 60), VerifyError::Expired),
        ("nbf", json!(now + 60), VerifyError::NotYetValid),
        ("iat", json!(now + 60), VerifyError::NotYetValid),
        ("aud", json!(["other-api"]), VerifyError::InvalidAudience),
        (
            "iss",
            json!(format!("{}/", server.uri())),
            VerifyError::InvalidIssuer,
        ),
        ("exp", json!("123"), VerifyError::InvalidClaims),
    ] {
        let mut claims = valid.clone();
        claims[name] = value;
        assert_eq!(
            verifier
                .verify(&sign_rsa("rsa", &claims))
                .await
                .expect_err("invalid claims must not authenticate"),
            expected,
            "claim {name}"
        );
    }
    for name in ["exp", "sub", "iss", "aud"] {
        let mut claims = valid.clone();
        claims.as_object_mut().expect("claim object").remove(name);
        assert_eq!(
            verifier
                .verify(&sign_rsa("rsa", &claims))
                .await
                .expect_err("required claim is missing"),
            VerifyError::InvalidClaims,
            "claim {name}"
        );
    }
    let mut within_skew = valid;
    within_skew["exp"] = json!(unix_now() - 1);
    verifier
        .verify(&sign_rsa("rsa", &within_skew))
        .await
        .expect("clock skew permits a small expiration difference");
}

#[tokio::test]
async fn no_downgrade_for_unsigned_symmetric_unknown_or_malformed_jose_headers() {
    let server = MockServer::start().await;
    let mut config = config(&server.uri());
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    let claims = claims(&server.uri());
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("rsa".into());
    let symmetric = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(b"test-only symmetric key").expect("test HMAC key"),
    )
    .expect("sign test HMAC JWT");
    let unsigned = format!(
        "{}.",
        compact(&json!({"alg": "none", "kid": "rsa"}), &claims)
    );
    let unknown = format!("{}.eA", compact(&json!({"alg": "future-alg"}), &claims));
    for token in [&symmetric, &unsigned, &unknown] {
        assert_eq!(
            verifier
                .verify(token)
                .await
                .expect_err("disallowed algorithm must fail closed"),
            VerifyError::UnsupportedAlgorithm
        );
    }
    for header in [
        json!({ "alg": 42, "kid": "rsa" }),
        json!({ "alg": "RS256", "kid": ["rsa"] }),
        json!({ "alg": "RS256", "kid": "rsa", "crit": ["custom"] }),
        json!({ "alg": "RS256", "kid": "rsa", "b64": false }),
    ] {
        let token = format!("{}.eA", compact(&header, &claims));
        assert_eq!(
            verifier
                .verify(&token)
                .await
                .expect_err("malformed JWS header must fail closed"),
            VerifyError::MalformedToken
        );
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("record requests")
            .is_empty(),
        "rejected headers must not trigger discovery or introspection"
    );
}

#[tokio::test]
async fn checks_key_type_use_algorithm_operations_and_ambiguity() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    let mut wrong_use = rsa_jwk("wrong-use");
    wrong_use["use"] = json!("enc");
    let mut wrong_algorithm = rsa_jwk("wrong-algorithm");
    wrong_algorithm["alg"] = json!("PS256");
    let mut wrong_ops = rsa_jwk("wrong-operations");
    wrong_ops["key_ops"] = json!(["encrypt"]);
    jwks_mock(jwks_response(vec![
        ec_jwk("wrong-type"),
        wrong_use,
        wrong_algorithm,
        wrong_ops,
        rsa_jwk("ambiguous"),
        rsa_jwk("ambiguous"),
    ]))
    .expect(1)
    .mount(&server)
    .await;
    let verifier = Verifier::new(config(&server.uri())).expect("valid verifier config");
    let claims = claims(&server.uri());
    for kid in [
        "wrong-type",
        "wrong-use",
        "wrong-algorithm",
        "wrong-operations",
        "ambiguous",
    ] {
        assert_eq!(
            verifier
                .verify(&sign_rsa(kid, &claims))
                .await
                .expect_err("JWK must satisfy all verification constraints"),
            VerifyError::IncompatibleKey,
            "key {kid}"
        );
    }
}
