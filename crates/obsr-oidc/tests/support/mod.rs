use std::{
    sync::OnceLock,
    time::{Duration, SystemTime},
};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
    },
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_oidc::{IntrospectionConfig, VerifierConfig};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, Respond, ResponseTemplate,
    matchers::{method, path},
};

pub(super) const DISCOVERY: &str = "/.well-known/openid-configuration";
pub(super) const JWKS: &str = "/jwks";
pub(super) const INTROSPECTION: &str = "/introspect";

pub(super) fn config(issuer: &str) -> VerifierConfig {
    VerifierConfig {
        issuer: issuer.parse().expect("test issuer URL"),
        audiences: vec!["obsr-api".into()],
        clock_skew: Duration::from_secs(5),
        jwks_cache_ttl: Duration::from_secs(120),
        insecure_allow_http_issuer: true,
        ca_file: None,
        introspection: None,
    }
}

pub(super) fn introspection_config() -> IntrospectionConfig {
    IntrospectionConfig {
        client_id: "caller: id".into(),
        client_secret: "opaque+secret".into(),
        cache_ttl: Duration::from_secs(60),
    }
}

pub(super) fn metadata(server: &MockServer, issuer: &str) -> Value {
    metadata_with(server, issuer, JWKS, INTROSPECTION)
}

pub(super) fn metadata_with(
    server: &MockServer,
    issuer: &str,
    jwks_path: &str,
    introspection_path: &str,
) -> Value {
    let base = server.uri();
    json!({
        "issuer": issuer,
        "jwks_uri": format!("{base}{jwks_path}"),
        "introspection_endpoint": format!("{base}{introspection_path}"),
    })
}

pub(super) fn discovery_mock(response: impl Respond + 'static, requests: u64) -> Mock {
    Mock::given(method("GET"))
        .and(path(DISCOVERY))
        .respond_with(response)
        .expect(requests)
}

pub(super) async fn mount_discovery(server: &MockServer) {
    discovery_mock(
        ResponseTemplate::new(200).set_body_json(metadata(server, &server.uri())),
        1,
    )
    .mount(server)
    .await;
}

// Only advance the clock between HTTP requests. A frozen current-thread runtime
// would otherwise auto-advance the request timeout while wiremock handles I/O.
pub(super) async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

pub(super) fn jwks_response(keys: Vec<Value>) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({ "keys": keys }))
}

pub(super) fn jwks_mock(response: ResponseTemplate) -> Mock {
    Mock::given(method("GET"))
        .and(path(JWKS))
        .respond_with(response)
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("test requires a post-epoch clock")
        .as_secs()
}

pub(super) fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer,
        "sub": "alice-subject",
        "aud": ["other-api", "obsr-api"],
        "exp": unix_now() + 600,
        "azp": "interactive-client",
        "scope": "read write",
        "groups": ["developers"],
    })
}

fn rsa() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).expect("generate test RSA key"))
}

fn ec() -> &'static EcdsaKeyPair {
    static KEY: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| {
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("generate test EC key")
    })
}

pub(super) fn rsa_jwk(kid: &str) -> Value {
    let key = rsa().public_key();
    json!({
        "kid": kid,
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "n": BASE64_URL_SAFE_NO_PAD.encode(key.modulus().big_endian_without_leading_zero()),
        "e": BASE64_URL_SAFE_NO_PAD.encode(key.exponent().big_endian_without_leading_zero()),
    })
}

pub(super) fn ec_jwk(kid: &str) -> Value {
    let point = ec().public_key().as_ref();
    json!({
        "kid": kid,
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "x": BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": BASE64_URL_SAFE_NO_PAD.encode(&point[33..]),
    })
}

pub(super) fn compact(header: &Value, payload: &Value) -> String {
    format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD.encode(header.to_string()),
        BASE64_URL_SAFE_NO_PAD.encode(payload.to_string()),
    )
}

pub(super) fn sign_rsa(kid: &str, claims: &Value) -> String {
    let input = compact(&json!({ "kid": kid, "alg": "RS256" }), claims);
    let mut signature = vec![0; rsa().public_modulus_len()];
    rsa()
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .expect("sign test RSA JWT");
    format!("{input}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature))
}

pub(super) fn sign_ec(kid: &str, claims: &Value) -> String {
    let input = compact(&json!({ "kid": kid, "alg": "ES256" }), claims);
    let signature = ec()
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("sign test EC JWT");
    format!("{input}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature))
}
