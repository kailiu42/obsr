use std::sync::Arc;

use obsr_oidc::{RelyingParty, RelyingPartyConfig, Verifier};
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "rp/authorization.rs"]
mod authorization;
#[path = "rp/grants.rs"]
mod grants;
#[expect(
    dead_code,
    reason = "only the RP tests that also verify bearer tokens use these fixtures"
)]
mod support;

const CLIENT_ID: &str = "web: client";
const CLIENT_SECRET: &str = " secret+ü:/ ";
const CALLBACK: &str = "https://ui.example/callback";
const LOGOUT_REDIRECT: &str = "https://ui.example/";
const AUTHORIZATION: &str = "/authorize";
const TOKEN: &str = "/token";
const LOGOUT: &str = "/logout";
const KID: &str = "provider-key";
const NONCE: &str = "login-request-nonce";

fn party(server: &MockServer) -> (Arc<Verifier>, RelyingParty) {
    let verifier = Arc::new(Verifier::new(support::config(&server.uri())).expect("test verifier"));
    let rp = RelyingParty::new(
        Arc::clone(&verifier),
        RelyingPartyConfig {
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            redirect_uri: CALLBACK.parse().expect("valid callback URL"),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            post_logout_redirect_uri: LOGOUT_REDIRECT.parse().expect("valid logout URL"),
        },
    );
    (verifier, rp)
}

fn provider_metadata(server: &MockServer) -> Value {
    let base = server.uri();
    let mut metadata = support::metadata(server, &base);
    metadata["authorization_endpoint"] = json!(format!("{base}{AUTHORIZATION}?tenant=obsr"));
    metadata["token_endpoint"] = json!(format!("{base}{TOKEN}"));
    metadata["end_session_endpoint"] = json!(format!("{base}{LOGOUT}"));
    metadata
}

fn discovery(document: Value) -> Mock {
    support::discovery_mock(ResponseTemplate::new(200).set_body_json(document), 1)
}

fn id_claims(issuer: &str) -> Value {
    let now = support::unix_now();
    json!({
        "iss": issuer,
        "sub": "alice-subject",
        "aud": CLIENT_ID,
        "exp": now + 600,
        "iat": now,
        "nonce": NONCE,
        "sid": "provider-session",
    })
}
