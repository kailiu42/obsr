mod support;

use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header, request::Builder},
    response::Response,
};
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use cookie::{Cookie, SameSite};
use obsr_api::Api;
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::testing::TestDb;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{sync::Barrier, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use url::{Url, form_urlencoded};

use support::backend::sources;
use support::fake_idp::{
    CALLBACK, CLIENT_ID, CLIENT_SECRET, CodeReply, END_SESSION, FakeIdp, INITIAL_SID, ROTATED_SID,
    RefreshReply,
};

const UI_BASE: &str = "https://build.example.test";
const LOGIN: &str = "/ui-api/v1/auth/login";
const LOGOUT: &str = "/ui-api/v1/auth/logout";
const LOGOUT_REDIRECT: &str = "/ui-api/v1/auth/logout/redirect";
const SESSION: &str = "/ui-api/v1/session";
const LOGIN_COOKIE: &str = "__Host-obsr_login";
const SESSION_COOKIE: &str = "__Host-obsr_session";
const CSRF_HEADER: &str = "x-csrf-token";
const TEST_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn config(issuer: &str, ui_base: &str, keys: Option<&str>) -> ApiConfig {
    let directory = tempfile::tempdir().expect("isolated API config directory");
    let path = directory.path().join("api.yaml");
    let secret = directory.path().join("web-secret");
    fs::write(&secret, CLIENT_SECRET).expect("write fixture web client secret");
    let keys_setting = keys.map_or_else(String::new, |keys| {
        let keys_file = directory.path().join("session-keys");
        fs::write(&keys_file, keys).expect("write fixture session key ring");
        format!("    session_keys_file: '{}'\n", keys_file.display())
    });
    fs::write(
        &path,
        format!(
            "\
database: {{url: 'postgres://unused@localhost/unused'}}
redis: {{url: 'redis://localhost:6379'}}
public:
  domain_mode: split
  api_url: 'https://api.example.test'
  ui_url: '{ui_base}'
api:
  rate_limit:
    enabled: false
oidc:
  issuer: '{issuer}'
  insecure_allow_http_issuer: true
  audiences: [obsr-api]
  clock_skew: '0s'
  jwks_cache_ttl: '10m'
  global_roles:
    staff: [site-staff]
    admin: [site-admins]
  web_client:
    client_id: '{CLIENT_ID}'
    client_secret_file: '{}'
    scopes: [openid, profile, email]
{keys_setting}    session:
      idle_timeout: '5m'
      max_lifetime: '1h'
      login_timeout: '2m'
",
            secret.display()
        ),
    )
    .expect("write fixture API config");
    obsr_config::load(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .expect("load fixture API config")
}

struct Fixture {
    db: TestDb,
    idp: FakeIdp,
    config: ApiConfig,
}

impl Fixture {
    async fn start() -> Self {
        let (db, idp) = tokio::join!(TestDb::start(), FakeIdp::start(UI_BASE));
        let config = config(idp.issuer(), UI_BASE, Some(TEST_KEY));
        Self { db, idp, config }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    fn api(&self) -> Api {
        Api::new(&self.config, self.pool().clone(), None, sources(&self.db))
            .expect("assemble configured API")
    }
}

async fn send(router: &Router, request: Builder) -> Response {
    router
        .clone()
        .oneshot(request.body(Body::empty()).expect("HTTP request"))
        .await
        .expect("infallible API router")
}

fn with_cookie(request: Builder, cookie: &str) -> Builder {
    request.header(header::COOKIE, cookie)
}

fn session(cookie: &str) -> Builder {
    with_cookie(Request::get(SESSION), cookie)
}

fn no_store(response: &Response) {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
}

fn location(response: &Response) -> &str {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response.headers()[header::LOCATION]
        .to_str()
        .expect("ASCII redirect")
}

fn set_cookies(response: &Response) -> impl Iterator<Item = Cookie<'_>> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            Cookie::parse(value.to_str().expect("ASCII Set-Cookie")).expect("valid response cookie")
        })
}

fn set_cookie<'a>(response: &'a Response, name: &str) -> Cookie<'a> {
    set_cookies(response)
        .find(|cookie| cookie.name() == name)
        .unwrap_or_else(|| panic!("response did not set {name}"))
}

fn client_cookie(cookie: &Cookie<'_>) -> String {
    format!("{}={}", cookie.name(), cookie.value())
}

fn host_cookie(cookie: &Cookie<'_>) {
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.same_site(), Some(SameSite::Lax));
    assert_eq!(cookie.path(), Some("/"));
    assert_eq!(cookie.domain(), None, "__Host- cookies must not set Domain");
}

fn assert_cleared(response: &Response, name: &str) {
    let cookie = set_cookie(response, name);
    assert!(cookie.value().is_empty(), "{name} still has a value");
    assert_eq!(cookie.max_age().map(|age| age.whole_seconds()), Some(0));
}

async fn json_body(response: Response) -> Value {
    let body = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read API body");
    serde_json::from_slice(&body).expect("JSON API body")
}

async fn problem(response: Response, status: StatusCode, code: &str) {
    assert_eq!(response.status(), status, "expected {code}");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body = json_body(response).await;
    assert_eq!(body["type"], "about:blank");
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["code"], code);
    assert!(
        body["title"]
            .as_str()
            .is_some_and(|title| !title.is_empty())
    );
}

async fn retryable_idp_outage(response: Response) {
    no_store(&response);
    assert!(
        response.headers()[header::RETRY_AFTER]
            .to_str()
            .expect("ASCII retry time")
            .parse::<u64>()
            .is_ok_and(|seconds| seconds > 0)
    );
    assert!(set_cookies(&response).all(|cookie| cookie.name() != SESSION_COOKIE));
    problem(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_provider_unavailable",
    )
    .await;
}

async fn current_user(response: Response) -> Value {
    no_store(&response);
    assert_eq!(response.status(), StatusCode::OK);
    let data = json_body(response).await;
    assert_eq!(data["user"]["login"], "alice");
    assert!(data["login_url"].is_null());
    data
}

async fn anonymous(response: Response, login_url: Option<&str>) {
    no_store(&response);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await,
        json!({"user": null, "csrf_token": null, "expires_at": null, "login_url": login_url}),
    );
}

fn assert_random_token(value: &str) {
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(value)
        .expect("base64url value");
    assert_eq!(bytes.len(), 32);
}

fn params(path: &str, names: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(names.iter().copied())
        .finish();
    format!("{path}?{query}")
}

struct Pending {
    authorization: Url,
    state: String,
    cookie: String,
}

async fn begin(router: &Router, return_to: &str) -> Pending {
    let response = send(
        router,
        Request::get(params(LOGIN, &[("return_to", return_to)])),
    )
    .await;
    no_store(&response);
    let authorization = Url::parse(location(&response)).expect("absolute IdP URL");
    let query: HashMap<_, _> = authorization.query_pairs().collect();
    let state = query["state"].to_string();
    let cookie = set_cookie(&response, LOGIN_COOKIE);
    host_cookie(&cookie);
    assert_eq!(cookie.max_age().map(|age| age.whole_seconds()), Some(120));
    assert_eq!(cookie.value(), state, "state is bound to the login cookie");
    assert_random_token(&state);
    assert_random_token(&query["nonce"]);
    assert_random_token(&query["code_challenge"]);
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["redirect_uri"], format!("{UI_BASE}{CALLBACK}"));
    assert_eq!(query["scope"], "openid profile email");
    assert_eq!(query["code_challenge_method"], "S256");
    Pending {
        authorization,
        state,
        cookie: client_cookie(&cookie),
    }
}

fn callback(state: &str, reply: (&str, &str)) -> Builder {
    Request::get(params(CALLBACK, &[("state", state), reply]))
}

async fn exchange(router: &Router, idp: &FakeIdp, pending: &Pending, reply: CodeReply) -> Response {
    let code = idp.authorize(&pending.authorization, reply);
    send(
        router,
        with_cookie(callback(&pending.state, ("code", &code)), &pending.cookie),
    )
    .await
}

async fn login(router: &Router, idp: &FakeIdp) -> String {
    let pending = begin(router, "/").await;
    let response = exchange(router, idp, &pending, CodeReply::Valid).await;
    assert_eq!(location(&response), format!("{UI_BASE}/"));
    client_cookie(&set_cookie(&response, SESSION_COOKIE))
}

fn rejected(response: &Response, code: &str) {
    no_store(response);
    assert_eq!(location(response), format!("{UI_BASE}/?login_error={code}"));
    assert_cleared(response, LOGIN_COOKIE);
    assert!(
        !set_cookies(response)
            .any(|cookie| cookie.name() == SESSION_COOKIE && !cookie.value().is_empty())
    );
}

async fn sql(pool: &PgPool, statement: &'static str) {
    assert_eq!(
        sqlx::query(statement)
            .execute(pool)
            .await
            .expect("arrange database fixture")
            .rows_affected(),
        1,
        "{statement}",
    );
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM ui_login_requests), (SELECT count(*) FROM ui_sessions)",
    )
    .fetch_one(pool)
    .await
    .expect("count pending logins and sessions")
}

async fn groups(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT g.title FROM groups g JOIN group_members m ON m.group_id = g.id \
         JOIN users u ON u.id = m.user_id WHERE u.login = 'alice' ORDER BY g.title",
    )
    .fetch_all(pool)
    .await
    .expect("read mirrored groups for Alice")
}

async fn stored_tokens(pool: &PgPool) -> (Vec<u8>, Vec<u8>, String) {
    sqlx::query_as("SELECT refresh_token_sealed, id_token_sealed, idp_sid FROM ui_sessions")
        .fetch_one(pool)
        .await
        .expect("read sealed tokens and IdP session")
}

async fn session_expiries(pool: &PgPool) -> (OffsetDateTime, OffsetDateTime) {
    sqlx::query_as("SELECT access_expires_at, expires_at FROM ui_sessions")
        .fetch_one(pool)
        .await
        .expect("read access and absolute session expiry")
}

fn open_refresh<'a>(cookie: &str, sealed: &'a mut [u8]) -> &'a str {
    let cookie_value = cookie.split_once('=').expect("fixture session cookie").1;
    let mut aad = [0; b"refresh".len() + 32];
    let (label, hash) = aad.split_at_mut(b"refresh".len());
    label.copy_from_slice(b"refresh");
    hash.copy_from_slice(&Sha256::digest(cookie_value.as_bytes()));
    let mut key = [0; 32];
    BASE64_STANDARD
        .decode_slice(TEST_KEY, &mut key)
        .expect("decode fixture session key");
    let cipher = RandomizedNonceKey::new(&AES_256_GCM, &key).expect("fixture session key");
    // The v1 envelope starts with a version byte and four-byte key ID before the nonce.
    let (nonce, payload) = sealed[5..]
        .split_first_chunk_mut::<NONCE_LEN>()
        .expect("fixture refresh token nonce");
    let opened = cipher
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            payload,
        )
        .expect("decrypt saved refresh token");
    std::str::from_utf8(opened).expect("UTF-8 refresh token")
}

fn assert_sealed(sealed: &[u8], raw: &str) {
    assert!(!sealed.is_empty(), "expected persisted ciphertext");
    assert!(
        !sealed.windows(raw.len()).any(|part| part == raw.as_bytes()),
        "database value contains a plaintext credential",
    );
}

#[tokio::test]
async fn login_sets_session_and_mirrors_identity_without_persisting_plaintext_tokens() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let router = fixture.api().router();
    let pending = begin(&router, "/projects?view=recent#owned").await;
    let (state_hash, verifier): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT state_hash, pkce_verifier_sealed FROM ui_login_requests")
            .fetch_one(pool)
            .await
            .expect("persisted pending login");
    assert_eq!(
        state_hash.as_slice(),
        &Sha256::digest(pending.state.as_bytes())[..]
    );
    let response = exchange(&router, &fixture.idp, &pending, CodeReply::Valid).await;
    no_store(&response);
    assert_eq!(
        location(&response),
        format!("{UI_BASE}/projects?view=recent#owned")
    );
    assert_cleared(&response, LOGIN_COOKIE);
    let cookie = set_cookie(&response, SESSION_COOKIE);
    host_cookie(&cookie);
    let age = cookie
        .max_age()
        .expect("bounded session cookie")
        .whole_seconds();
    assert!((3598..=3600).contains(&age), "session cookie Max-Age {age}");
    assert_random_token(cookie.value());
    let browser_cookie = client_cookie(&cookie);
    assert_eq!(counts(pool).await, (0, 1));

    let grants = fixture.idp.token_forms().await;
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["grant_type"], "authorization_code");
    assert_sealed(&verifier, &grants[0]["code_verifier"]);
    let id_hash: Vec<u8> = sqlx::query_scalar("SELECT id_hash FROM ui_sessions")
        .fetch_one(pool)
        .await
        .expect("session lookup key");
    assert_eq!(
        id_hash.as_slice(),
        &Sha256::digest(cookie.value().as_bytes())[..]
    );
    let (refresh, id, sid) = stored_tokens(pool).await;
    let tokens = fixture.idp.last_tokens();
    assert_sealed(
        &refresh,
        tokens.refresh.as_deref().expect("refresh token issued"),
    );
    assert_sealed(&id, tokens.id.as_deref().expect("ID token issued"));
    assert_eq!(sid, INITIAL_SID);

    let data = current_user(send(&router, session(&browser_cookie)).await).await;
    assert_eq!(
        data["user"],
        json!({
            "login": "alice",
            "realname": "Alice Builder",
            "email": "alice@example.test",
            "global_roles": ["Staff"],
            "is_admin": false,
            "home_project": "home:alice",
        })
    );
    assert_eq!(groups(pool).await, ["build", "site-staff"]);
    assert_random_token(data["csrf_token"].as_str().expect("CSRF token"));
    let expires_at = OffsetDateTime::parse(
        data["expires_at"].as_str().expect("session expiry"),
        &Rfc3339,
    )
    .expect("RFC 3339 session expiry");
    let stored_expiry: OffsetDateTime = sqlx::query_scalar("SELECT expires_at FROM ui_sessions")
        .fetch_one(pool)
        .await
        .expect("session absolute expiry");
    assert_eq!(expires_at.unix_timestamp(), stored_expiry.unix_timestamp());

    let xml = send(
        &router,
        with_cookie(Request::get("/person/alice"), &browser_cookie),
    )
    .await;
    assert_eq!(xml.status(), StatusCode::UNAUTHORIZED);
    assert!(
        xml.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .expect("challenge")
            .starts_with("Bearer ")
    );
    assert_eq!(
        xml.headers()[header::CONTENT_TYPE],
        "application/xml; charset=utf-8"
    );
    let pretend_bearer =
        Request::get(SESSION).header(header::AUTHORIZATION, format!("Bearer {}", tokens.access));
    anonymous(send(&router, pretend_bearer).await, Some(LOGIN)).await;

    let pending = begin(&router, "/").await;
    let code = fixture
        .idp
        .authorize(&pending.authorization, CodeReply::Valid);
    let resumed = || {
        with_cookie(
            with_cookie(callback(&pending.state, ("code", &code)), &pending.cookie),
            &browser_cookie,
        )
    };
    let response = send(&router, resumed()).await;
    assert_eq!(location(&response), format!("{UI_BASE}/"));
    let replacement = client_cookie(&set_cookie(&response, SESSION_COOKIE));
    assert_ne!(replacement, browser_cookie);
    assert_eq!(
        counts(pool).await,
        (0, 1),
        "callback revokes the former session"
    );
    current_user(send(&router, session(&replacement)).await).await;
    let response = send(&router, session(&browser_cookie)).await;
    assert_cleared(&response, SESSION_COOKIE);
    anonymous(response, Some(LOGIN)).await;
    rejected(&send(&router, resumed()).await, "login_expired");
    assert_eq!(
        fixture.idp.token_forms().await.len(),
        2,
        "successful callback is one-time"
    );
    fixture.db.close().await;
}

#[tokio::test]
async fn missing_mismatched_unknown_and_consumed_state_never_reach_the_token_endpoint() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pending = begin(&router, "/").await;
    let code = fixture
        .idp
        .authorize(&pending.authorization, CodeReply::Valid);
    let other = BASE64_URL_SAFE_NO_PAD.encode([0x42; 32]);
    let other_cookie = format!("{LOGIN_COOKIE}={other}");
    for (request, expected) in [
        (callback(&pending.state, ("code", &code)), "invalid_state"),
        (
            with_cookie(callback(&pending.state, ("code", &code)), &other_cookie),
            "invalid_state",
        ),
        (
            with_cookie(callback(&other, ("code", &code)), &other_cookie),
            "login_expired",
        ),
    ] {
        rejected(&send(&router, request).await, expected);
    }
    assert_eq!(counts(fixture.pool()).await, (1, 0));
    let denied = with_cookie(
        callback(&pending.state, ("error", "access_denied")),
        &pending.cookie,
    );
    rejected(&send(&router, denied).await, "access_denied");
    let replay = with_cookie(callback(&pending.state, ("code", &code)), &pending.cookie);
    rejected(&send(&router, replay).await, "login_expired");

    let expired = begin(&router, "/").await;
    sql(
        fixture.pool(),
        "UPDATE ui_login_requests SET expires_at = clock_timestamp()",
    )
    .await;
    let code = fixture
        .idp
        .authorize(&expired.authorization, CodeReply::Valid);
    let response = send(
        &router,
        with_cookie(callback(&expired.state, ("code", &code)), &expired.cookie),
    )
    .await;
    rejected(&response, "login_expired");
    assert_eq!(counts(fixture.pool()).await, (0, 0));
    assert!(fixture.idp.token_forms().await.is_empty());
    fixture.db.close().await;
}

#[tokio::test]
async fn callback_rejects_bad_pkce_token_claims_and_invalid_identity_mappings() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pool = fixture.pool();
    let pending = begin(&router, "/").await;
    sql(
        pool,
        "UPDATE ui_login_requests SET pkce_verifier_sealed = \
              set_byte(pkce_verifier_sealed, octet_length(pkce_verifier_sealed) - 1, 255 # \
              get_byte(pkce_verifier_sealed, octet_length(pkce_verifier_sealed) - 1))",
    )
    .await;
    rejected(
        &exchange(&router, &fixture.idp, &pending, CodeReply::Valid).await,
        "invalid_state",
    );
    assert!(
        fixture.idp.token_forms().await.is_empty(),
        "tampering must fail before exchange"
    );

    let cases = [
        (CodeReply::RejectPkce, "invalid_grant"),
        (CodeReply::Unavailable, "idp_unavailable"),
        (CodeReply::WrongNonce, "invalid_token"),
        (CodeReply::WrongAudience, "invalid_token"),
        (CodeReply::WrongIssuer, "invalid_token"),
        (CodeReply::WrongSignature, "invalid_token"),
        (CodeReply::Expired, "invalid_token"),
        (CodeReply::WrongAuthorizedParty, "invalid_token"),
        (CodeReply::DifferentAccessSubject, "invalid_token"),
    ];
    for (reply, expected) in cases {
        let pending = begin(&router, "/").await;
        let response = exchange(&router, &fixture.idp, &pending, reply).await;
        assert_eq!(
            location(&response),
            format!("{UI_BASE}/?login_error={expected}"),
            "{reply:?}"
        );
        rejected(&response, expected);
        assert_eq!(counts(pool).await, (0, 0), "{reply:?}");
    }
    assert_eq!(fixture.idp.token_forms().await.len(), cases.len());
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM user_identities")
        .fetch_one(pool)
        .await
        .expect("count identities");
    assert_eq!(
        accounts, 0,
        "rejected token sets must never reach identity provisioning"
    );

    login(&router, &fixture.idp).await;
    let pending = begin(&router, "/").await;
    rejected(
        &exchange(&router, &fixture.idp, &pending, CodeReply::ExistingLogin).await,
        "login_conflict",
    );
    sql(
        pool,
        "UPDATE users SET suspended_at = clock_timestamp() WHERE login = 'alice'",
    )
    .await;
    // A fresh API instance must see the persisted suspension, not its former cached principal.
    let replica = fixture.api().router();
    let pending = begin(&replica, "/").await;
    rejected(
        &exchange(&replica, &fixture.idp, &pending, CodeReply::Valid).await,
        "inactive_user",
    );
    assert_eq!(counts(pool).await, (0, 1));
    fixture.db.close().await;
}

#[tokio::test]
async fn inactive_sessions_clear_cookies_and_cleanup_removes_abandoned_rows() {
    let fixture = Fixture::start().await;
    let api = fixture.api();
    let router = api.router();
    let pool = fixture.pool();
    let cookie = login(&router, &fixture.idp).await;
    sql(
        pool,
        "UPDATE ui_sessions SET last_seen_at = clock_timestamp() - interval '6 minutes'",
    )
    .await;
    let response = send(&router, session(&cookie)).await;
    assert_cleared(&response, SESSION_COOKIE);
    anonymous(response, Some(LOGIN)).await;
    assert_eq!(counts(pool).await, (0, 0), "idle expiry revokes the row");

    let cookie = login(&router, &fixture.idp).await;
    sql(
        pool,
        "UPDATE ui_sessions SET last_seen_at = clock_timestamp() - interval '6 minutes'",
    )
    .await;
    let response = send(&router, with_cookie(Request::post(LOGOUT), &cookie)).await;
    no_store(&response);
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "idle-expired logout does not require CSRF"
    );
    assert_cleared(&response, SESSION_COOKIE);
    assert_eq!(counts(pool).await, (0, 0));

    let cookie = login(&router, &fixture.idp).await;
    sql(
        pool,
        "UPDATE ui_sessions SET expires_at = clock_timestamp()",
    )
    .await;
    let response = send(&router, session(&cookie)).await;
    assert_cleared(&response, SESSION_COOKIE);
    anonymous(response, Some(LOGIN)).await;
    begin(&router, "/").await;
    sql(
        pool,
        "UPDATE ui_login_requests SET expires_at = clock_timestamp()",
    )
    .await;
    let live = login(&router, &fixture.idp).await;

    let shutdown = CancellationToken::new();
    let cleanup = tokio::spawn({
        let shutdown = shutdown.clone();
        async move { api.session_cleanup(shutdown).await }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while counts(pool).await != (0, 1) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cleanup removes absolute-expired sessions and abandoned logins");
    shutdown.cancel();
    cleanup.await.expect("join cleanup");
    current_user(send(&router, session(&live)).await).await;
    fixture.db.close().await;
}

async fn access_due(pool: &PgPool) {
    sql(
        pool,
        "UPDATE ui_sessions SET access_expires_at = clock_timestamp()",
    )
    .await;
}

#[tokio::test]
async fn two_api_instances_refresh_once_rotate_tokens_and_update_mirrored_groups() {
    let fixture = Fixture::start().await;
    let first = fixture.api().router();
    let second = fixture.api().router();
    let pool = fixture.pool();
    let cookie = login(&first, &fixture.idp).await;
    let old = fixture.idp.last_tokens();
    let stored = stored_tokens(pool).await;
    let barrier = Arc::new(Barrier::new(10));
    let mut requests = JoinSet::new();
    access_due(pool).await;
    for router in [&first, &second].into_iter().cycle().take(10) {
        let router = Router::clone(router);
        let barrier = Arc::clone(&barrier);
        let request = session(&cookie);
        requests.spawn(async move {
            barrier.wait().await;
            send(&router, request).await
        });
    }
    while let Some(result) = requests.join_next().await {
        current_user(result.expect("join replica request")).await;
    }
    let grants = fixture.idp.token_forms().await;
    assert_eq!(
        grants.len(),
        2,
        "one exchange followed by one refresh across replicas"
    );
    assert_eq!(grants[1]["grant_type"], "refresh_token");
    assert_eq!(
        Some(grants[1]["refresh_token"].as_str()),
        old.refresh.as_deref()
    );
    assert_eq!(groups(pool).await, ["review", "site-admins"]);
    let data = current_user(send(&first, session(&cookie)).await).await;
    assert_eq!(data["user"]["global_roles"], json!(["Admin"]));
    assert_eq!(data["user"]["is_admin"], true);

    let rotated = fixture.idp.last_tokens();
    let (refresh, id, sid) = stored_tokens(pool).await;
    assert_ne!(refresh, stored.0);
    assert_ne!(id, stored.1);
    assert_eq!(sid, ROTATED_SID);
    assert_sealed(
        &refresh,
        rotated.refresh.as_deref().expect("rotated refresh token"),
    );
    assert_sealed(&id, rotated.id.as_deref().expect("rotated ID token"));
    fixture.idp.refresh_with(RefreshReply::Retain);
    access_due(pool).await;
    current_user(send(&second, session(&cookie)).await).await;
    let grants = fixture.idp.token_forms().await;
    assert_eq!(grants.len(), 3);
    assert_eq!(
        Some(grants[2]["refresh_token"].as_str()),
        rotated.refresh.as_deref()
    );
    assert_eq!(
        stored_tokens(pool).await,
        (refresh, id, sid),
        "omitted fields preserve stored credentials"
    );
    fixture.db.close().await;
}

#[tokio::test]
async fn refresh_keeps_the_session_on_outage_but_revokes_on_rejection_or_identity_change() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pool = fixture.pool();
    let cookie = login(&router, &fixture.idp).await;
    access_due(pool).await;
    let stored = stored_tokens(pool).await;
    fixture.idp.refresh_with(RefreshReply::Unavailable);
    retryable_idp_outage(send(&router, session(&cookie)).await).await;
    assert_eq!(
        stored_tokens(pool).await,
        stored,
        "outage must not change persisted credentials"
    );
    fixture.idp.refresh_with(RefreshReply::Rotate);
    current_user(send(&router, session(&cookie)).await).await;

    for reply in [RefreshReply::InvalidGrant, RefreshReply::DifferentUser] {
        let cookie = if matches!(reply, RefreshReply::InvalidGrant) {
            cookie.clone()
        } else {
            login(&router, &fixture.idp).await
        };
        fixture.idp.refresh_with(reply);
        access_due(pool).await;
        let response = send(&router, session(&cookie)).await;
        no_store(&response);
        assert_cleared(&response, SESSION_COOKIE);
        problem(response, StatusCode::UNAUTHORIZED, "session_expired").await;
        assert_eq!(counts(pool).await, (0, 0));
        anonymous(send(&router, session(&cookie)).await, Some(LOGIN)).await;
    }
    fixture.db.close().await;
}

async fn retry_with_rotated_token(router: &Router, idp: &FakeIdp, cookie: &str, rotated: &str) {
    current_user(send(router, session(cookie)).await).await;
    let grants = idp.token_forms().await;
    assert_eq!(grants.len(), 3, "login, failed refresh, and retry");
    assert_ne!(grants[1]["refresh_token"], rotated);
    assert_eq!(grants[2]["refresh_token"], rotated);
}

async fn refresh_preserves_rotation_during_jwks_outage(id_token: bool) {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pool = fixture.pool();
    let cookie = login(&router, &fixture.idp).await;
    access_due(pool).await;
    let (_, previous_id, previous_sid) = stored_tokens(pool).await;
    let expiries = session_expiries(pool).await;
    fixture
        .idp
        .refresh_with(RefreshReply::RotateUnpublishedKey { id_token });
    fixture.idp.jwks_available(false);

    // A cold replica can fetch JWKS without hitting the login router's refresh cooldown.
    let replica = fixture.api().router();
    retryable_idp_outage(send(&replica, session(&cookie)).await).await;
    let issued = fixture.idp.last_tokens();
    let rotated = issued
        .refresh
        .as_deref()
        .expect("IdP rotated refresh token");
    let (mut refresh, id, sid) = stored_tokens(pool).await;
    assert_eq!(open_refresh(&cookie, &mut refresh), rotated);
    assert_eq!(id, previous_id);
    assert_eq!(sid, previous_sid);
    assert_eq!(session_expiries(pool).await, expiries);
    assert_eq!(groups(pool).await, ["build", "site-staff"]);

    fixture.idp.jwks_available(true);
    fixture.idp.refresh_with(RefreshReply::Rotate);
    retry_with_rotated_token(&router, &fixture.idp, &cookie, rotated).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn refresh_preserves_rotation_during_id_token_jwks_outage() {
    refresh_preserves_rotation_during_jwks_outage(true).await;
}

#[tokio::test]
async fn refresh_preserves_rotation_during_access_token_jwks_outage() {
    refresh_preserves_rotation_during_jwks_outage(false).await;
}

#[tokio::test]
async fn refresh_preserves_rotation_when_identity_sync_fails() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pool = fixture.pool();
    let cookie = login(&router, &fixture.idp).await;
    access_due(pool).await;
    sqlx::raw_sql(
        "
        CREATE FUNCTION fail_identity_sync() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'fixture identity sync failure';
        END;
        $$;
        CREATE TRIGGER fail_identity_sync BEFORE UPDATE ON users
            FOR EACH ROW EXECUTE FUNCTION fail_identity_sync();
        ",
    )
    .execute(pool)
    .await
    .expect("install the identity sync failure trigger");

    let response = send(&router, session(&cookie)).await;
    assert!(set_cookies(&response).all(|cookie| cookie.name() != SESSION_COOKIE));
    problem(
        response,
        StatusCode::INTERNAL_SERVER_ERROR,
        "uncaught_exception",
    )
    .await;
    let issued = fixture.idp.last_tokens();
    let rotated = issued
        .refresh
        .as_deref()
        .expect("IdP rotated refresh token");
    let (mut refresh, _, _) = stored_tokens(pool).await;
    assert_eq!(open_refresh(&cookie, &mut refresh), rotated);
    assert_eq!(groups(pool).await, ["build", "site-staff"]);

    sqlx::query("DROP TRIGGER fail_identity_sync ON users")
        .execute(pool)
        .await
        .expect("restore identity sync");
    retry_with_rotated_token(&router, &fixture.idp, &cookie, rotated).await;
    assert_eq!(groups(pool).await, ["review", "site-admins"]);
    fixture.db.close().await;
}

#[tokio::test]
async fn refresh_preserves_rotation_after_request_is_aborted() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let pool = fixture.pool();
    let cookie = login(&router, &fixture.idp).await;
    let previous = stored_tokens(pool).await.0;
    access_due(pool).await;
    fixture.idp.delay_refresh(Duration::from_millis(500));

    let request = session(&cookie);
    let request_router = router.clone();
    let task = tokio::spawn(async move { send(&request_router, request).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while fixture.idp.token_forms().await.len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("IdP received the refresh grant");
    task.abort();
    assert!(task.await.expect_err("request was aborted").is_cancelled());

    let mut refresh = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let refresh: Vec<u8> =
                sqlx::query_scalar("SELECT refresh_token_sealed FROM ui_sessions")
                    .fetch_one(pool)
                    .await
                    .expect("read persisted refresh token");
            if refresh != previous {
                break refresh;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("refresh rotation was saved despite request cancellation");
    let issued = fixture.idp.last_tokens();
    let rotated = issued
        .refresh
        .as_deref()
        .expect("IdP rotated refresh token");
    assert_eq!(open_refresh(&cookie, &mut refresh), rotated);
    current_user(send(&router, session(&cookie)).await).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn logout_checks_csrf_and_uses_a_browser_redirect_to_keep_tokens_out_of_json() {
    let fixture = Fixture::start().await;
    let router = fixture.api().router();
    let cookie = login(&router, &fixture.idp).await;
    let tokens = fixture.idp.last_tokens();
    let data = current_user(send(&router, session(&cookie)).await).await;
    let csrf = data["csrf_token"].as_str().expect("session CSRF token");
    let other = login(&router, &fixture.idp).await;
    let other_data = current_user(send(&router, session(&other)).await).await;
    let other_csrf = other_data["csrf_token"]
        .as_str()
        .expect("other session CSRF token");
    assert_ne!(csrf, other_csrf);
    let logout = || with_cookie(Request::post(LOGOUT), &cookie);
    for denied in [
        logout(),
        logout().header(CSRF_HEADER, BASE64_URL_SAFE_NO_PAD.encode([7; 32])),
        logout().header(CSRF_HEADER, other_csrf),
        logout()
            .header(CSRF_HEADER, csrf)
            .header("sec-fetch-site", "cross-site"),
        logout()
            .header(CSRF_HEADER, csrf)
            .header(header::ORIGIN, "https://other.example.test"),
        Request::post(LOGOUT).header("sec-fetch-site", "cross-site"),
        Request::post(LOGOUT).header(header::ORIGIN, "https://other.example.test"),
    ] {
        let response = send(&router, denied).await;
        no_store(&response);
        assert!(!set_cookies(&response).any(|cookie| cookie.name() == SESSION_COOKIE));
        problem(response, StatusCode::FORBIDDEN, "csrf_failed").await;
        assert_eq!(
            counts(fixture.pool()).await,
            (0, 2),
            "CSRF denial changed session state"
        );
    }
    current_user(send(&router, session(&cookie)).await).await;
    // Local revocation must work even if the current access token is due for refresh and the IdP
    // token endpoint is offline. Keep the second session to catch revoking by user rather than ID.
    assert_eq!(
        sqlx::query("UPDATE ui_sessions SET access_expires_at = clock_timestamp()")
            .execute(fixture.pool())
            .await
            .expect("age access tokens")
            .rows_affected(),
        2
    );
    fixture.idp.refresh_with(RefreshReply::Unavailable);
    let response = send(
        &router,
        logout()
            .header(CSRF_HEADER, csrf)
            .header(header::ORIGIN, UI_BASE),
    )
    .await;
    no_store(&response);
    assert_eq!(response.status(), StatusCode::OK);
    assert_cleared(&response, SESSION_COOKIE);
    let handoff = set_cookies(&response)
        .find(|cookie| cookie.name() != SESSION_COOKIE && !cookie.value().is_empty())
        .expect("encrypted logout handoff cookie");
    assert_eq!(handoff.secure(), Some(true));
    assert_eq!(handoff.http_only(), Some(true));
    let handoff_name = handoff.name().to_owned();
    let handoff_cookie = client_cookie(&handoff);
    let id_token = tokens.id.as_deref().expect("initial ID token");
    assert!(!handoff_cookie.contains(id_token));
    let body = json_body(response).await;
    let redirect = Url::parse(UI_BASE)
        .expect("UI base")
        .join(
            body["logout_url"]
                .as_str()
                .expect("same-origin logout handoff"),
        )
        .expect("navigate to logout handoff");
    assert_eq!(redirect.as_str(), format!("{UI_BASE}{LOGOUT_REDIRECT}"));
    assert!(!body.to_string().contains(id_token));
    let browser_request = || with_cookie(Request::get(redirect.path()), &handoff_cookie);
    let response = send(&router, browser_request().header("sec-fetch-mode", "cors")).await;
    assert!(!response.headers().contains_key(header::LOCATION));
    problem(response, StatusCode::FORBIDDEN, "navigation_required").await;
    let response = send(
        &router,
        browser_request().header("sec-fetch-mode", "navigate"),
    )
    .await;
    no_store(&response);
    assert_cleared(&response, &handoff_name);
    let end_session = Url::parse(location(&response)).expect("IdP logout URL");
    assert_eq!(
        end_session.origin().ascii_serialization(),
        fixture.idp.base()
    );
    assert_eq!(end_session.path(), END_SESSION);
    let query: HashMap<_, _> = end_session.query_pairs().collect();
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["post_logout_redirect_uri"], format!("{UI_BASE}/"));
    assert_eq!(query["id_token_hint"], id_token);
    assert_eq!(
        fixture.idp.token_forms().await.len(),
        2,
        "logout did not refresh credentials"
    );
    assert_eq!(counts(fixture.pool()).await, (0, 1));

    let response = send(&router, session(&cookie)).await;
    assert_cleared(&response, SESSION_COOKIE);
    anonymous(response, Some(LOGIN)).await;
    for request in [
        logout(),
        with_cookie(Request::post(LOGOUT), "__Host-obsr_session=not-a-session"),
        Request::post(LOGOUT),
    ] {
        let response = send(&router, request).await;
        no_store(&response);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            json!({"logout_url": format!("{UI_BASE}/")})
        );
    }
    fixture.db.close().await;
}

#[tokio::test]
async fn disabled_bff_and_ui_routing_fail_with_problem_json() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let issuer = "https://issuer.example.test/realm";
    for (base, keys) in [
        (UI_BASE, None),
        (UI_BASE, Some("AAAA")),
        ("http://build.example.test", Some(TEST_KEY)),
        ("https://build.example.test/prefix", Some(TEST_KEY)),
    ] {
        assert!(
            Api::new(
                &config(issuer, base, keys),
                pool.clone(),
                None,
                sources(&db)
            )
            .is_err(),
            "{base}, keys={keys:?}"
        );
    }
    assert!(
        Api::new(
            &config(issuer, "http://localhost:8080", Some(TEST_KEY)),
            pool.clone(),
            None,
            sources(&db),
        )
        .is_ok()
    );
    let mut disabled = config(issuer, UI_BASE, Some(TEST_KEY));
    disabled.oidc.web_client = None;
    disabled.api.max_body_size = NonZeroUsize::new(8).expect("fixture body limit");
    let router = Api::new(&disabled, pool.clone(), None, sources(&db))
        .expect("start with BFF disabled")
        .router();
    for request in [
        Request::get(LOGIN),
        Request::get(CALLBACK),
        Request::post(LOGOUT),
        Request::get("/ui-api/v2/unknown"),
    ] {
        problem(
            send(&router, request).await,
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await;
    }
    problem(
        send(&router, Request::put(SESSION)).await,
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
    )
    .await;
    anonymous(send(&router, Request::get(SESSION)).await, None).await;
    let response = router
        .oneshot(
            Request::post(LOGOUT)
                .header(header::CONTENT_LENGTH, "9")
                .body(Body::from("123456789"))
                .expect("oversized request"),
        )
        .await
        .expect("response");
    problem(response, StatusCode::PAYLOAD_TOO_LARGE, "request_too_large").await;

    disabled.api.rate_limit.enabled = true;
    disabled.api.rate_limit.anonymous.per_second = NonZeroU32::MIN;
    disabled.api.rate_limit.anonymous.burst = NonZeroU32::MIN;
    let router = Api::new(&disabled, pool.clone(), None, sources(&db))
        .expect("rate-limited API")
        .router();
    let peer = "192.0.2.20:1234"
        .parse::<SocketAddr>()
        .expect("fixture socket address");
    let request = || Request::get(SESSION).extension(ConnectInfo(peer));
    anonymous(send(&router, request()).await, None).await;
    let response = send(&router, request()).await;
    assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    problem(response, StatusCode::TOO_MANY_REQUESTS, "too_many_requests").await;
    db.close().await;
}
