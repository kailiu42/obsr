use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio::task::JoinHandle;

use super::tls::{self, Pki};

pub(crate) const CLIENT_ID: &str = "tls-fixture-worker";
pub(crate) const SECRET: &str = "initial-test-secret";

#[derive(Clone)]
pub(crate) struct Credentials(Arc<Mutex<Issued>>);

struct Issued {
    secret: String,
    count: u64,
    unavailable: bool,
    failures: usize,
}

impl Credentials {
    pub(crate) fn interrupt(&self) {
        self.0.lock().expect("IdP credentials").unavailable = true;
    }

    pub(crate) fn failures(&self) -> usize {
        self.0.lock().expect("IdP credentials").failures
    }

    pub(super) fn generation(&self, authorization: &str) -> Option<u64> {
        let generation = authorization
            .strip_prefix("Bearer fixture-access-")?
            .parse()
            .ok()?;
        let count = self.0.lock().expect("IdP credentials").count;
        (generation > 0 && generation <= count).then_some(generation)
    }

    pub(crate) fn rotate(&self, new_secret: &str) {
        self.0.lock().expect("IdP credentials").secret = new_secret.to_owned();
    }
}

#[derive(Clone)]
struct IdpState {
    issuer: String,
    expires_in: u64,
    credentials: Credentials,
    untrusted_gets: Arc<AtomicUsize>,
}

pub(crate) struct Idp {
    pub(crate) issuer: String,
    pub(crate) credentials: Credentials,
    untrusted_gets: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Idp {
    pub(crate) fn untrusted_gets(&self) -> usize {
        self.untrusted_gets.load(Ordering::Relaxed)
    }

    pub(crate) async fn start(pki: &Pki, expires_in: u64) -> Self {
        let (listener, address) = tls::bind().await;
        let issuer = format!("https://{address}/realm");
        let credentials = Credentials(Arc::new(Mutex::new(Issued {
            secret: SECRET.into(),
            count: 0,
            unavailable: false,
            failures: 0,
        })));
        let untrusted_gets = Arc::new(AtomicUsize::new(0));
        let state = IdpState {
            issuer: issuer.clone(),
            expires_in,
            credentials: credentials.clone(),
            untrusted_gets: Arc::clone(&untrusted_gets),
        };
        let router = Router::new()
            .route("/realm/.well-known/openid-configuration", get(discovery))
            .route("/realm/token", post(token))
            .route("/realm/untrusted-input", get(untrusted_input))
            .with_state(state);
        Self {
            issuer,
            credentials,
            untrusted_gets,
            task: pki.http(listener, router),
        }
    }
}

async fn untrusted_input(State(state): State<IdpState>) -> StatusCode {
    state.untrusted_gets.fetch_add(1, Ordering::Relaxed);
    StatusCode::FORBIDDEN
}

impl Drop for Idp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn discovery(State(state): State<IdpState>) -> impl IntoResponse {
    Json(json!({
        "issuer": state.issuer,
        "token_endpoint": format!("{}/token", state.issuer),
        "token_endpoint_auth_methods_supported": ["client_secret_basic"]
    }))
}

async fn token(State(state): State<IdpState>, headers: HeaderMap, body: Bytes) -> Response {
    let mut issued = state.credentials.0.lock().expect("IdP credentials");
    let encoded = STANDARD.encode(format!("{CLIENT_ID}:{}", issued.secret));
    if headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(format!("Basic {encoded}").as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !body
        .split(|&byte| byte == b'&')
        .any(|field| field == b"grant_type=client_credentials")
        || body
            .split(|&byte| byte == b'&')
            .any(|field| field.starts_with(b"client_secret="))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if issued.unavailable {
        issued.failures += 1;
        return (StatusCode::SERVICE_UNAVAILABLE, "never-log-this-body").into_response();
    }
    issued.count += 1;
    Json(json!({
        "access_token": format!("fixture-access-{}", issued.count),
        "token_type": "Bearer",
        "expires_in": state.expires_in
    }))
    .into_response()
}
