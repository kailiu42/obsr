use std::{
    env::VarError,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(unix)]
use std::fs;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use keyring_core::{CredentialStore, Entry, mock};
use reqwest::{
    header::{HeaderValue, WWW_AUTHENTICATE},
    redirect,
};
use serde_json::{Value, json};
use url::form_urlencoded;
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{header as has_header, method, path},
};

use super::*;
use super::{
    discovery::Metadata,
    env::{parse_access_token, parse_client_secret},
    token::TokenResponse,
};
use crate::config::{Config, TokenMode};

const CLIENT: &str = "obsr-osc";
const USER_ACCESS: &str = "cached-user-token";
const USER_REFRESH: &str = "cached-refresh-token";

#[derive(Default)]
struct Ui(Mutex<Vec<(Url, String, Option<Url>)>>);

impl DeviceFlowUi for Ui {
    fn show(&self, uri: &Url, code: &str, complete: Option<&Url>) -> io::Result<()> {
        self.0.lock().expect("prompt lock poisoned").push((
            uri.clone(),
            code.to_owned(),
            complete.cloned(),
        ));
        Ok(())
    }
}

fn auth(server: &MockServer, state: &Path) -> Authenticator {
    let host = Config::load_with_env(
        None,
        Some(&format!("{}/api", server.uri())),
        &[
            "allow_http=1".to_owned(),
            "oidc_token_store=file".to_owned(),
        ],
        None,
        |_| None,
    )
    .expect("mock OAuth host")
    .active;
    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("OAuth HTTP client");
    let mut auth = Authenticator::new(client, host, state.to_owned()).without_ci_env();
    auth.test_sleep = Some(Box::new(|_| {}));
    auth
}

fn issuer(server: &MockServer) -> Url {
    Url::parse(&format!("{}/realms/obsr", server.uri())).expect("mock issuer URL")
}

fn endpoint(server: &MockServer, path: &str) -> Url {
    Url::parse(&format!("{}{path}", server.uri())).expect("mock endpoint URL")
}

fn metadata(server: &MockServer) -> Value {
    json!({
        "issuer": issuer(server),
        "device_authorization_endpoint": endpoint(server, "/device"),
        "token_endpoint": endpoint(server, "/token"),
        "revocation_endpoint": endpoint(server, "/revoke"),
    })
}

fn device(server: &MockServer) -> Value {
    json!({
        "device_code": "device-nonce",
        "user_code": "TEST-123",
        "verification_uri": endpoint(server, "/verify"),
        "verification_uri_complete": endpoint(server, "/verify?user_code=TEST-123"),
        "expires_in": 300,
        "interval": 0,
    })
}

fn bearer(access: &str, refresh: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
}

fn oauth_error(error: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({
        "error": error,
        "error_description": "untrusted-server-text",
    }))
}

fn form_has(key: &'static str, value: &'static str) -> impl Fn(&Request) -> bool {
    move |request| form_urlencoded::parse(&request.body).any(|(k, v)| k == key && v == value)
}

async fn oidc(server: &MockServer, response: Value) {
    Mock::given(method("GET"))
        .and(path("/realms/obsr/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(server)
        .await;
}

async fn resource(server: &MockServer, location: &str, apiurl: &Url) {
    Mock::given(method("GET"))
        .and(path(location))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": apiurl,
            "authorization_servers": [issuer(server), "http://ignore.example"]
        })))
        .expect(1)
        .mount(server)
        .await;
}

async fn device_code(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/device"))
        .and(form_has("client_id", CLIENT))
        .respond_with(ResponseTemplate::new(200).set_body_json(device(server)))
        .expect(1)
        .mount(server)
        .await;
}

async fn seed(auth: &Authenticator, server: &MockServer, expires_in: u64) -> TokenSet {
    let metadata: Metadata = serde_json::from_value(metadata(server)).expect("mock metadata");
    let token = TokenSet::new(
        &auth.host,
        issuer(server),
        metadata,
        "openid offline_access".to_owned(),
        TokenResponse {
            access_token: USER_ACCESS.to_owned(),
            token_type: "Bearer".to_owned(),
            refresh_token: Some(USER_REFRESH.to_owned()),
            expires_in: Some(expires_in),
            scope: None,
        },
    )
    .expect("valid cached token");
    let _lock = auth.store.lock().await.expect("token cache lock");
    auth.store.set(&token).await.expect("seed cached login");
    token
}

fn mock_store(auth: &mut Authenticator, dir: &Path, mode: TokenMode) -> Entry {
    auth.store = Store::new(dir.to_owned(), &auth.host.apiurl, mode);
    let store: Arc<CredentialStore> = mock::Store::new().expect("mock keyring");
    let entry = Entry::new_in_store(&store, "obsr-osc", auth.host.apiurl.as_str())
        .expect("mock keyring entry");
    auth.store.set_test_store(store);
    entry
}

#[tokio::test]
async fn challenge_discovers_oidc_and_polls_at_the_advertised_rate() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, &dir.path().join("tokens"));
    let intervals = Arc::new(Mutex::new(Vec::new()));
    let waits = Arc::clone(&intervals);
    auth.test_sleep = Some(Box::new(move |duration| {
        waits
            .lock()
            .expect("poll interval lock")
            .push(duration.as_secs());
    }));
    let mut challenge = HeaderMap::new();
    challenge.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"first\","),
    );
    challenge.append(WWW_AUTHENTICATE, HeaderValue::from_str(&format!(
        "Negotiate dG9rZW4=, bEaReR realm=\"part, \\\"quoted\\\"\", RESOURCE_METADATA = \"{}/resource?hint=two,parts\", Basic realm=\"last\"",
        server.uri()
    )).expect("challenge header"));
    resource(&server, "/resource", &auth.host.apiurl).await;
    oidc(&server, metadata(&server)).await;
    device_code(&server).await;
    let polls = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has(
            "grant_type",
            "urn:ietf:params:oauth:grant-type:device_code",
        ))
        .and(form_has("device_code", "device-nonce"))
        .respond_with(
            move |_: &Request| match polls.fetch_add(1, Ordering::Relaxed) {
                0 | 1 => oauth_error("authorization_pending"),
                2 => oauth_error("slow_down"),
                _ => bearer("device-token", "device-refresh"),
            },
        )
        .expect(4)
        .mount(&server)
        .await;

    let ui = Ui::default();
    assert_eq!(auth.token().await.expect("anonymous first request"), None);
    let acquired = auth
        .after_unauthorized(&challenge, None, Some(&ui))
        .await
        .expect("device authorization");
    assert_eq!(acquired.as_deref(), Some("device-token"));
    assert_eq!(*intervals.lock().expect("poll interval lock"), [1, 1, 1, 6]);
    assert_eq!(
        *ui.0.lock().expect("prompt lock"),
        [(
            endpoint(&server, "/verify"),
            "TEST-123".to_owned(),
            Some(endpoint(&server, "/verify?user_code=TEST-123"))
        )]
    );
    assert_eq!(auth.token().await.expect("load cached token"), acquired);
}

#[tokio::test]
async fn well_known_fallback_uses_path_suffix_and_retries_default_scope_once() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let auth = auth(&server, dir.path());
    resource(
        &server,
        "/.well-known/oauth-protected-resource/api",
        &auth.host.apiurl,
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/realms/obsr/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let mut metadata = metadata(&server);
    metadata["scopes_supported"] = json!(["offline_access", "email"]);
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server/realms/obsr"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .and(form_has("scope", "offline_access"))
        .respond_with(oauth_error("invalid_scope"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .and(form_has("scope", "openid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(device(&server)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(bearer("openid-token", "openid-refresh"))
        .expect(1)
        .mount(&server)
        .await;

    let login = auth
        .login(&HeaderMap::new(), &Ui::default(), false)
        .await
        .expect("device login");
    assert_eq!(login.issuer, issuer(&server));
    assert_eq!(
        auth.token().await.expect("load the token").as_deref(),
        Some("openid-token")
    );
}

#[tokio::test]
async fn device_poll_errors_stop_without_persisting_credentials() {
    for (code, expected) in [
        ("access_denied", AuthError::AccessDenied),
        ("expired_token", AuthError::DeviceExpired),
    ] {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("temporary state");
        let mut auth = auth(&server, dir.path());
        auth.host.issuer = Some(issuer(&server));
        oidc(&server, metadata(&server)).await;
        device_code(&server).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(oauth_error(code))
            .expect(1)
            .mount(&server)
            .await;
        let error = auth
            .login(&HeaderMap::new(), &Ui::default(), false)
            .await
            .expect_err(code);
        assert_eq!(error.to_string(), expected.to_string());
        assert_eq!(auth.token().await.expect("no cached token"), None);
    }
}

#[tokio::test]
async fn explicit_scope_is_sent_verbatim_and_never_replaced() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    auth.host.issuer = Some(issuer(&server));
    auth.host.default_scopes = false;
    auth.host.scopes = vec!["profile".to_owned(), "custom".to_owned()];
    let mut metadata = metadata(&server);
    metadata["scopes_supported"] = json!(["openid"]);
    oidc(&server, metadata).await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .and(form_has("scope", "profile custom"))
        .respond_with(oauth_error("invalid_scope"))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        auth.login(&HeaderMap::new(), &Ui::default(), false).await,
        Err(AuthError::InvalidScope)
    ));
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/device")
            .count(),
        1
    );
}

#[tokio::test]
async fn rejects_metadata_identity_mismatch_and_insecure_issuer() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    let ui = Ui::default();
    let wrong = endpoint(&server, "/somebody-elses-api");
    resource(&server, "/.well-known/oauth-protected-resource/api", &wrong).await;
    assert!(matches!(
        auth.login(&HeaderMap::new(), &ui, false).await,
        Err(AuthError::ResourceMismatch)
    ));

    auth.host.issuer = Some(Url::parse("http://not-loopback.example").expect("insecure issuer"));
    assert!(matches!(
        auth.login(&HeaderMap::new(), &ui, false).await,
        Err(AuthError::UnsafeUrl)
    ));

    auth.host.issuer = Some(issuer(&server));
    let mut metadata = metadata(&server);
    metadata["issuer"] = json!(endpoint(&server, "/wrong-issuer"));
    oidc(&server, metadata).await;
    assert!(matches!(
        auth.login(&HeaderMap::new(), &ui, false).await,
        Err(AuthError::IssuerMismatch)
    ));
    assert!(ui.0.lock().expect("prompt lock").is_empty());
}

#[tokio::test]
async fn refuses_oauth_post_redirects_without_disclosing_the_location() {
    let issuer_server = MockServer::start().await;
    let destination = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&issuer_server, dir.path());
    auth.host.issuer = Some(issuer(&issuer_server));
    auth.client_secret = Some(EnvCredential::Valid("top-secret-client-secret".to_owned()));
    let mut metadata = metadata(&issuer_server);
    metadata["token_endpoint"] = json!(endpoint(&issuer_server, "/token?private=secret-url-param"));
    oidc(&issuer_server, metadata).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", endpoint(&destination, "/forwarded").as_str()),
        )
        .expect(1)
        .mount(&issuer_server)
        .await;
    let error = auth.token().await.expect_err("OAuth redirect was accepted");
    assert!(matches!(error, AuthError::Redirect(_)));
    let diagnostic = format!("{error} {error:?} {auth:?}");
    assert!(!diagnostic.contains("top-secret-client-secret"));
    assert!(!diagnostic.contains("secret-url-param"));
    assert!(
        destination
            .received_requests()
            .await
            .expect("recorded destination requests")
            .is_empty()
    );
}

#[tokio::test]
async fn concurrent_refresh_rotates_the_shared_record_only_once() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let first = auth(&server, dir.path());
    let second = auth(&server, dir.path());
    let old = seed(&first, &server, 10).await;
    let diagnostic = format!("{old:?}");
    assert!(!diagnostic.contains(USER_ACCESS) && !diagnostic.contains(USER_REFRESH));

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has("grant_type", "refresh_token"))
        .and(form_has("refresh_token", USER_REFRESH))
        .respond_with(
            bearer("fresh-access", "rotated-refresh").set_delay(Duration::from_millis(40)),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (left, right) = tokio::join!(first.token(), second.token());
    assert_eq!(
        left.expect("first refresh").as_deref(),
        Some("fresh-access")
    );
    assert_eq!(
        right.expect("second refresh").as_deref(),
        Some("fresh-access")
    );
    assert_eq!(
        first
            .store
            .get()
            .await
            .expect("read cache")
            .expect("rotated record")
            .refresh_token
            .as_deref(),
        Some("rotated-refresh")
    );
}

#[tokio::test]
async fn invalid_refresh_requires_interaction_and_insufficient_scope_never_prompts() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    auth.host.issuer = Some(issuer(&server));
    seed(&auth, &server, 3600).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has("refresh_token", USER_REFRESH))
        .respond_with(oauth_error("invalid_grant"))
        .expect(1)
        .mount(&server)
        .await;
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer error=\"insufficient_scope\""),
    );
    let ui = Ui::default();
    assert!(matches!(
        auth.after_unauthorized(&headers, Some(USER_ACCESS), Some(&ui))
            .await,
        Err(AuthError::InsufficientScope)
    ));
    let no_challenge = HeaderMap::new();
    assert!(matches!(
        auth.after_unauthorized(&no_challenge, Some(USER_ACCESS), None)
            .await,
        Err(AuthError::LoginRequired)
    ));
    assert_eq!(
        auth.token()
            .await
            .expect("invalid grant removed cached record"),
        None
    );

    oidc(&server, metadata(&server)).await;
    device_code(&server).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has("device_code", "device-nonce"))
        .respond_with(bearer("new-access", "new-refresh"))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        auth.after_unauthorized(&no_challenge, None, Some(&ui))
            .await
            .expect("device reacquisition")
            .as_deref(),
        Some("new-access")
    );
    assert_eq!(ui.0.lock().expect("prompt lock").len(), 1);
}

#[tokio::test]
async fn explicit_login_reuses_the_cache_unless_forced() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    auth.host.issuer = Some(issuer(&server));
    let cached = seed(&auth, &server, 3600).await;
    let ui = Ui::default();
    assert_eq!(
        auth.login(&HeaderMap::new(), &ui, false)
            .await
            .expect("cached login"),
        cached.login()
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );

    oidc(&server, metadata(&server)).await;
    device_code(&server).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(bearer("forced-login-token", "forced-login-refresh"))
        .expect(1)
        .mount(&server)
        .await;
    auth.login(&HeaderMap::new(), &ui, true)
        .await
        .expect("forced login");
    assert_eq!(
        auth.token()
            .await
            .expect("forced login persisted")
            .as_deref(),
        Some("forced-login-token")
    );
    assert_eq!(ui.0.lock().expect("prompt lock").len(), 1);
    auth.host.client_id.push_str("-changed");
    assert_eq!(
        auth.token()
            .await
            .expect("cache from a different client is ignored"),
        None
    );
}

#[test]
fn access_token_environment_parses_and_validates_bearer_syntax() {
    for value in [
        Err(VarError::NotPresent),
        Ok(String::new()),
        Ok(" \t\n".into()),
    ] {
        assert!(parse_access_token(value).is_none());
    }
    let credential = parse_access_token(Ok(" tok\n".into())).expect("trimmed token");
    assert_eq!(credential.get().expect("valid token"), "tok");
    for value in [
        Ok("bad token".into()),
        Ok("tök".into()),
        Err(VarError::NotUnicode("undecodable-os-value".into())),
    ] {
        let credential = parse_access_token(value).expect("supplied invalid token");
        assert!(matches!(
            credential.get(),
            Err(AuthError::InvalidEnvironmentCredential("OSC_ACCESS_TOKEN"))
        ));
    }
}

#[test]
fn client_secret_environment_preserves_spaces_but_removes_line_endings() {
    for value in [
        Err(VarError::NotPresent),
        Ok(String::new()),
        Ok(" \t\n".into()),
    ] {
        assert!(parse_client_secret(value).is_none());
    }
    let credential = parse_client_secret(Ok(" pass word \r\n".into())).expect("trimmed secret");
    assert_eq!(credential.get().expect("valid secret"), " pass word ");
    let credential = parse_client_secret(Err(VarError::NotUnicode("undecodable-os-value".into())))
        .expect("supplied invalid secret");
    assert!(matches!(
        credential.get(),
        Err(AuthError::InvalidEnvironmentCredential(
            "OSC_OIDC_CLIENT_SECRET"
        ))
    ));
}

#[test]
fn environment_credentials_are_redacted_from_diagnostics() {
    let secret = "private-test-secret";
    let credential = parse_client_secret(Ok(secret.into())).expect("supplied secret");
    assert!(!format!("{credential:?}").contains(secret));

    let invalid = "invalid test token";
    let error = parse_access_token(Ok(invalid.into()))
        .expect("supplied invalid token")
        .get()
        .expect_err("invalid credential");
    assert!(!error.to_string().contains(invalid));
}

#[tokio::test]
async fn invalid_environment_token_stops_all_auth_entry_points() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let state = dir.path().join("tokens");
    let mut auth = auth(&server, &state);
    auth.host.issuer = Some(issuer(&server));
    auth.access_token = parse_access_token(Ok("bad token".into()));
    let headers = HeaderMap::new();
    let ui = Ui::default();
    for error in [
        auth.token()
            .await
            .expect_err("invalid token, not anonymous"),
        auth.login(&headers, &ui, false)
            .await
            .expect_err("invalid token, not a device login"),
        auth.after_unauthorized(&headers, None, Some(&ui))
            .await
            .expect_err("invalid token, not a challenge retry"),
    ] {
        assert!(matches!(
            error,
            AuthError::InvalidEnvironmentCredential("OSC_ACCESS_TOKEN")
        ));
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
    assert!(!state.exists());
}

#[tokio::test]
async fn invalid_environment_secret_does_not_fall_back_to_the_secret_file() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    auth.host.issuer = Some(issuer(&server));
    auth.host.client_secret_file = Some(dir.path().join("missing-client-secret"));
    auth.client_secret = parse_client_secret(Err(VarError::NotUnicode("invalid-secret".into())));
    assert!(matches!(
        auth.token().await,
        Err(AuthError::InvalidEnvironmentCredential(
            "OSC_OIDC_CLIENT_SECRET"
        ))
    ));
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn environment_token_takes_precedence_without_refresh_or_persistence() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let state = dir.path().join("tokens");
    let mut auth = auth(&server, &state);
    auth.host.issuer = Some(issuer(&server));
    auth.client_secret = Some(EnvCredential::Valid("ignored-machine-secret".to_owned()));
    auth.access_token = parse_access_token(Ok(" use-this-token \n".into()));
    let ui = Ui::default();
    assert_eq!(
        auth.token()
            .await
            .expect("supplied access token")
            .as_deref(),
        Some("use-this-token")
    );
    assert_eq!(
        auth.after_unauthorized(&HeaderMap::new(), Some("rejected"), Some(&ui))
            .await
            .expect("no replay"),
        None
    );
    assert!(!state.exists());
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn client_credentials_discover_after_401_and_are_cached_only_in_memory() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let state = dir.path().join("tokens");
    let mut auth = auth(&server, &state);
    auth.client_secret = Some(EnvCredential::Valid("pass:word".to_owned()));
    auth.host.client_secret_file = Some(dir.path().join("must-not-read-this"));
    assert_eq!(
        auth.token().await.expect("anonymous before discovery"),
        None
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
    resource(
        &server,
        "/.well-known/oauth-protected-resource/api",
        &auth.host.apiurl,
    )
    .await;
    oidc(&server, metadata(&server)).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has("grant_type", "client_credentials"))
        .and(has_header(
            "authorization",
            format!("Basic {}", STANDARD.encode("obsr-osc:pass%3Aword")),
        ))
        .respond_with(bearer("machine-access", "unexpected-refresh"))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        auth.after_unauthorized(&HeaderMap::new(), None, None)
            .await
            .expect("client credentials")
            .as_deref(),
        Some("machine-access")
    );
    assert_eq!(
        auth.token().await.expect("machine token cache").as_deref(),
        Some("machine-access")
    );
    assert!(!state.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn restricted_origin_ignores_ci_env_but_uses_private_configured_secret_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    let secret = dir.path().join("client-secret");
    fs::write(&secret, "host-secret\n").expect("write configured secret");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).expect("overly broad mode");
    auth.host.client_secret_file = Some(secret.clone());
    auth.host.issuer = Some(issuer(&server));
    auth.client_secret = Some(EnvCredential::Valid("wrong-ci-secret".to_owned()));
    auth.access_token = Some(EnvCredential::Valid("wrong-ci-token".to_owned()));
    let auth = auth.without_ci_env();
    assert!(matches!(
        auth.token().await,
        Err(AuthError::SecretPermissions)
    ));

    fs::set_permissions(secret, fs::Permissions::from_mode(0o600)).expect("private secret mode");
    let mut metadata = metadata(&server);
    metadata["token_endpoint_auth_methods_supported"] = json!(["client_secret_post"]);
    oidc(&server, metadata).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(form_has("client_secret", "host-secret"))
        .and(form_has("client_id", CLIENT))
        .respond_with(bearer("host-token", "ignored-machine-refresh"))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        auth.token()
            .await
            .expect("configured secret file token")
            .as_deref(),
        Some("host-token")
    );
}

#[tokio::test]
async fn logout_revokes_the_refresh_token_and_clears_both_backends() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    let entry = mock_store(&mut auth, dir.path(), TokenMode::File);
    let mut value = seed(&auth, &server, 3600).await;
    value.access_token = format!(
        "e30.{}.signature",
        URL_SAFE_NO_PAD.encode(br#"{"preferred_username":"alice"}"#)
    );
    let keyring_record = serde_json::to_vec(&value).expect("serialize keyring token");
    entry
        .set_secret(&keyring_record)
        .expect("additional keyring token");
    {
        let _lock = auth.store.lock().await.expect("token cache lock");
        auth.store.set(&value).await.expect("write JWT to file");
    }
    assert_eq!(
        auth.current_login()
            .await
            .expect("read login claim")
            .as_deref(),
        Some("alice")
    );
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .and(form_has("token", USER_REFRESH))
        .and(form_has("token_type_hint", "refresh_token"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    auth.logout()
        .await
        .expect("local logout despite IdP outage");
    assert_eq!(auth.token().await.expect("empty file storage"), None);
    assert!(matches!(
        entry.get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn file_cache_permissions_are_private_and_repaired_on_read() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let state = dir.path().join("tokens");
    let auth = auth(&server, &state);
    seed(&auth, &server, 3600).await;
    let filename = format!("{}.json", URL_SAFE_NO_PAD.encode(auth.host.apiurl.as_str()));
    let token_file = state.join(filename);
    let mode = |path: &Path| {
        fs::metadata(path)
            .expect("private cache path")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&token_file), 0o600);
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755))
        .expect("relax state dir permissions");
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o644))
        .expect("relax token file permissions");
    assert_eq!(
        auth.token().await.expect("read repaired token").as_deref(),
        Some(USER_ACCESS)
    );
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&token_file), 0o600);
}

#[tokio::test]
async fn auto_keyring_failure_keeps_the_newest_token_authoritative_in_the_file() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().expect("temporary state");
    let mut auth = auth(&server, dir.path());
    let entry = mock_store(&mut auth, dir.path(), TokenMode::Auto);
    let mut token = seed(&auth, &server, 3600).await;
    assert_eq!(
        auth.token()
            .await
            .expect("read keyring credentials")
            .as_deref(),
        Some(USER_ACCESS)
    );
    let mock = entry
        .as_any()
        .downcast_ref::<mock::Cred>()
        .expect("injected mock credential");
    mock.set_error(keyring_core::Error::TooLong("secret".to_owned(), 42));
    token.access_token = "file-fallback-token".to_owned();
    {
        let _lock = auth.store.lock().await.expect("token cache lock");
        auth.store.set(&token).await.expect("fallback write");
    }
    let stale: TokenSet =
        serde_json::from_slice(&entry.get_secret().expect("stale keyring credentials"))
            .expect("parse stale keyring record");
    assert_eq!(stale.access_token, USER_ACCESS);
    assert_eq!(
        auth.token()
            .await
            .expect("prefer newer fallback")
            .as_deref(),
        Some("file-fallback-token")
    );
}

#[cfg(target_os = "linux")]
fn linux_keyring_fixture(dir: &Path) -> (TokenSet, std::path::PathBuf) {
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .expect("temporary directory name");
    let apiurl = Url::parse(&format!("https://keyring-test.invalid/{name}")).expect("test API URL");
    let token = serde_json::from_value(json!({
        "version": 1,
        "apiurl": apiurl.as_str(),
        "issuer": "https://issuer.invalid/",
        "client_id": CLIENT,
        "scope": "openid",
        "access_token": USER_ACCESS,
        "refresh_token": USER_REFRESH,
        "token_endpoint": "https://issuer.invalid/token",
    }))
    .expect("legacy token record");
    let file = dir.join(format!("{}.json", URL_SAFE_NO_PAD.encode(apiurl.as_str())));
    (token, file)
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated D-Bus session with an unlocked real Secret Service"]
fn linux_native_keyring_roundtrip() {
    assert!(
        std::env::var_os("OBSR_TEST_ISOLATED_SECRET_SERVICE").as_deref()
            == Some(std::ffi::OsStr::new("1"))
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
        "run on a disposable session bus with an unlocked Secret Service and set \
         OBSR_TEST_ISOLATED_SECRET_SERVICE=1"
    );

    let dir = tempfile::tempdir().expect("temporary state");
    let (mut token, file) = linux_keyring_fixture(dir.path());
    let native: Arc<CredentialStore> =
        zbus_secret_service_keyring_store::Store::new().expect("connect to Secret Service");
    // Seed the legacy identity independently of the OBSR store.
    let entry = Entry::new_in_store(&native, "obsr-osc", token.apiurl.as_str())
        .expect("legacy native entry");
    entry
        .set_secret(&serde_json::to_vec(&token).expect("serialize legacy token"))
        .expect("seed legacy binary record");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Tokio runtime");
    let open = |apiurl: &Url| Store::new(dir.path().to_owned(), apiurl, TokenMode::Keyring);
    let store = open(&token.apiurl);
    runtime.block_on(async {
        let legacy = store
            .get()
            .await
            .expect("read legacy entry")
            .expect("token");
        assert_eq!(legacy.access_token, USER_ACCESS);
        assert_eq!(legacy.refresh_token.as_deref(), Some(USER_REFRESH));
        token.access_token = "rotated-access-token".to_owned();
        token.refresh_token = Some("rotated-refresh-token".to_owned());
        let _lock = store.lock().await.expect("token cache lock");
        store.set(&token).await.expect("overwrite native entry");
    });
    assert_eq!(
        entry.get_secret().expect("native entry after overwrite"),
        serde_json::to_vec(&token).expect("serialize rotated token")
    );
    assert!(!file.try_exists().expect("check for plaintext cache"));
    drop(store);
    let reopened = open(&token.apiurl);
    runtime.block_on(async {
        let saved = reopened.get().await.expect("reopen store").expect("token");
        assert_eq!(saved.access_token, token.access_token);
        assert_eq!(saved.refresh_token, token.refresh_token);
        let _lock = reopened.lock().await.expect("token cache lock");
        reopened.delete().await.expect("delete native entry");
        assert!(reopened.get().await.expect("read after deletion").is_none());
    });
    assert!(matches!(
        entry.get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
    assert!(!file.try_exists().expect("check for plaintext cache"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_explicit_keyring_without_bus_fails_without_plaintext() {
    const CHILD: &str = "OBSR_TEST_KEYRING_NO_BUS_CHILD";
    let dir = tempfile::tempdir().expect("temporary state");
    if std::env::var_os(CHILD).is_none() {
        // An explicit nonexistent socket prevents discovery of the desktop bus.
        let (_, module) = module_path!().split_once("::").expect("test module path");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg(format!(
                "{module}::linux_explicit_keyring_without_bus_fails_without_plaintext"
            ))
            .env(CHILD, "1")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/no-bus", dir.path().display()),
            )
            .output()
            .expect("run no-bus test subprocess");
        assert!(
            output.status.success(),
            "no-bus subprocess failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let (token, file) = linux_keyring_fixture(dir.path());
    let store = Store::new(dir.path().to_owned(), &token.apiurl, TokenMode::Keyring);
    let _lock = store.lock().await.expect("token cache lock");
    assert!(matches!(
        store.get().await,
        Err(AuthError::KeyringUnavailable)
    ));
    assert!(matches!(
        store.set(&token).await,
        Err(AuthError::KeyringUnavailable)
    ));
    assert!(!file.try_exists().expect("check for plaintext cache"));
}
