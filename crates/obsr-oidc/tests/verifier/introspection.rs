use std::time::Duration;

use base64::prelude::{BASE64_STANDARD, Engine as _};
use obsr_oidc::{TokenSource, Verifier, VerifyError};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string, header, method, path},
};

use crate::support::{
    INTROSPECTION, JWKS, advance, config, discovery_mock, introspection_config, metadata,
    metadata_with, mount_discovery, unix_now,
};

#[tokio::test]
async fn coalesces_and_caches_active_opaque_token_with_basic_client_auth() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    let authorization = format!(
        "Basic {}",
        BASE64_STANDARD.encode("caller%3A+id:opaque%2Bsecret")
    );
    Mock::given(method("POST"))
        .and(path(INTROSPECTION))
        .and(header("authorization", authorization))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(body_string("token=opaque%2Btoken"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "active": true, "sub": "opaque-subject", "scope": "read" }))
                .set_delay(Duration::from_millis(20)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut config = config(&server.uri());
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    let raw = "opaque+token";
    let (first, second, third) = tokio::join!(
        verifier.verify(raw),
        verifier.verify(raw),
        verifier.verify(raw)
    );
    for verified in [first, second, third, verifier.verify(raw).await] {
        let token = verified.expect("active opaque token");
        assert_eq!(token.source, TokenSource::Introspection);
        assert_eq!(token.issuer, server.uri());
        assert_eq!(token.subject, "opaque-subject");
        assert_eq!(token.scopes, ["read"]);
        assert_eq!(token.expires_at, None);
    }
}

#[tokio::test]
async fn caches_inactivity_and_rejects_conflicting_or_missing_introspection_claims() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    let mut config = config(&server.uri());
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    let now = unix_now();
    for (raw, response, expected) in [
        (
            "inactive",
            json!({ "active": false }),
            VerifyError::Inactive,
        ),
        (
            "foreign",
            json!({ "active": true, "sub": "s", "iss": "https://other.example" }),
            VerifyError::InvalidIssuer,
        ),
        (
            "other-aud",
            json!({ "active": true, "sub": "s", "aud": "other-api" }),
            VerifyError::InvalidAudience,
        ),
        (
            "expired",
            json!({ "active": true, "sub": "s", "exp": now - 60 }),
            VerifyError::Expired,
        ),
        (
            "no-sub",
            json!({ "active": true }),
            VerifyError::InvalidClaims,
        ),
    ] {
        Mock::given(method("POST"))
            .and(path(INTROSPECTION))
            .and(body_string(format!("token={raw}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            verifier
                .verify(raw)
                .await
                .expect_err("invalid opaque token"),
            expected,
            "opaque case {raw}"
        );
    }
    assert_eq!(
        verifier
            .verify("inactive")
            .await
            .expect_err("negative cache hit"),
        VerifyError::Inactive
    );
}

#[tokio::test]
async fn undecodable_compact_header_is_opaque_but_expiry_caps_positive_cache_ttl() {
    let server = MockServer::start().await;
    mount_discovery(&server).await;
    Mock::given(method("POST"))
        .and(path(INTROSPECTION))
        .and(body_string("token=%21%21.payload.signature"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "sub": "opaque-subject",
            "exp": unix_now() - 1,
            "aud": "obsr-api",
            "iss": server.uri(),
        })))
        .expect(2)
        .mount(&server)
        .await;
    let mut config = config(&server.uri());
    config.clock_skew = Duration::from_secs(30);
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    for _ in 0..2 {
        let token = verifier
            .verify("!!.payload.signature")
            .await
            .expect("active opaque token within allowed clock skew");
        assert_eq!(token.subject, "opaque-subject");
        assert_eq!(token.audiences, ["obsr-api"]);
    }
}

#[tokio::test]
async fn rediscovers_moved_introspection_endpoint() {
    const MOVED_INTROSPECTION: &str = "/introspect-v2";
    let server = MockServer::start().await;
    let issuer = server.uri();
    let initial = discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(&server, &issuer)),
        1,
    )
    .mount_as_scoped(&server)
    .await;
    Mock::given(method("POST"))
        .and(path(INTROSPECTION))
        .and(body_string("token=opaque"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let mut config = config(&issuer);
    config.introspection = Some(introspection_config());
    let verifier = Verifier::new(config).expect("valid verifier config");
    assert_eq!(
        verifier
            .verify("opaque")
            .await
            .expect_err("old introspection endpoint is gone"),
        VerifyError::IdpUnavailable
    );
    drop(initial);

    discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata_with(
            &server,
            &issuer,
            JWKS,
            MOVED_INTROSPECTION,
        )),
        1,
    )
    .mount(&server)
    .await;
    Mock::given(method("POST"))
        .and(path(MOVED_INTROSPECTION))
        .and(body_string("token=opaque"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "active": true, "sub": "moved-subject" })),
        )
        .expect(1)
        .mount(&server)
        .await;

    advance(30).await;
    let token = verifier
        .verify("opaque")
        .await
        .expect("retry uses the replacement introspection endpoint");
    assert_eq!(token.source, TokenSource::Introspection);
    assert_eq!(token.subject, "moved-subject");
}
