use obsr_oidc::{ConfigError, Verifier, VerifyError};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use crate::support::{DISCOVERY, config, introspection_config, metadata};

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
        assert_eq!(verifier.cached_issuer(), Some(exact.as_str()));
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
        Mock::given(method("GET"))
            .and(path(DISCOVERY))
            .respond_with(ResponseTemplate::new(200).set_body_json(document))
            .expect(1)
            .mount(&server)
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

#[test]
fn plaintext_issuer_needs_explicit_opt_in() {
    let mut config = config("http://localhost:8080");
    config.insecure_allow_http_issuer = false;
    assert!(matches!(Verifier::new(config), Err(ConfigError::Issuer)));
}
