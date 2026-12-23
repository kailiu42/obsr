use std::{fmt::Write as _, fs, num::NonZeroUsize, os::unix::fs::PermissionsExt as _, sync::Arc};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_api::Api;
use obsr_backend::{source::BackendSourceService, testing::TestSourceStore};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::{pool::Db, testing::TestDb};
use obsr_model::xml::{self as model_xml, ApiStatus, status::StatusItem};
use serde_json::json;
use tower::ServiceExt;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string_contains, method, path},
};

#[path = "ui_session.rs"]
pub mod ui_session;
#[path = "xml.rs"]
pub mod xml;

pub const ALICE: &str = "source-alice";
pub const BOB: &str = "source-bob";
pub const ADMIN: &str = "source-admin";
pub const XML_BODY_LIMIT: usize = 4096;

pub struct TriggerRing<'a> {
    pub active: &'a str,
    pub keys: &'a [(&'a str, [u8; 32])],
}

const API_XML: &str = "application/xml; charset=utf-8";
// See crates/obsr-compat-qa/recordings/upstream/p1/{build-results,buildinfo}/manifest.json.
const BACKEND_XML: &str = "text/xml";
const API_OK: &[u8] = include_bytes!(
    "../../../obsr-compat-qa/recordings/upstream/p1/package-meta/001-create-package.body.xml"
);
const BACKEND_OK: &[u8] = include_bytes!(
    "../../../obsr-compat-qa/recordings/upstream/p1/prjconf/002-write-config.body.xml"
);

pub struct SourceApi {
    router: Router,
    idp: MockServer,
    store: TestSourceStore,
    db: TestDb,
}

impl SourceApi {
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// Starts a source API after applying test-specific settings.
    pub async fn start_with(configure: impl FnOnce(&mut ApiConfig)) -> Self {
        Self::initialize(None, configure, |api, _| api).await
    }

    /// Starts a source API with a custom request body limit.
    pub async fn start_with_body_limit(body_limit: NonZeroUsize) -> Self {
        Self::start_with(|config| config.api.max_body_size = body_limit).await
    }

    pub async fn configured(
        repo_url: Option<&str>,
        configure: impl FnOnce(Api, &Db) -> Api,
    ) -> Self {
        Self::initialize(repo_url, |_| {}, configure).await
    }

    async fn initialize(
        repo_url: Option<&str>,
        configure_settings: impl FnOnce(&mut ApiConfig),
        configure_api: impl FnOnce(Api, &Db) -> Api,
    ) -> Self {
        let db = TestDb::start().await;
        if let Some(url) = repo_url {
            let mut tx = db.db().pool().begin().await.expect("begin shard setup");
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind: ShardKind::Repo,
                        name: "test-repo",
                        internal_url: url,
                        external_url: url,
                        default: ShardDefault::Promote,
                    },
                )
                .await
                .expect("register test repository shard");
            tx.commit().await.expect("commit shard setup");
        }
        let store = TestSourceStore::start(db.db()).await;
        let (idp, mut config) = Self::identity().await;
        configure_settings(&mut config);
        let router = configure_api(source_replica(&config, db.db(), &store), db.db()).router();
        Self {
            router,
            idp,
            store,
            db,
        }
    }

    pub async fn identity() -> (MockServer, ApiConfig) {
        Self::identity_config(None).await
    }

    pub async fn identity_with_keys(ring: TriggerRing<'_>) -> (MockServer, ApiConfig) {
        Self::identity_config(Some(ring)).await
    }

    pub fn trigger_config(&self, ring: Option<TriggerRing<'_>>) -> ApiConfig {
        config(&format!("{}/realm/", self.idp.uri()), ring)
    }

    async fn identity_config(ring: Option<TriggerRing<'_>>) -> (MockServer, ApiConfig) {
        let idp = MockServer::start().await;
        let issuer = format!("{}/realm/", idp.uri());
        Mock::given(method("GET"))
            .and(path("/realm/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "jwks_uri": format!("{}/jwks", idp.uri()),
                "introspection_endpoint": format!("{}/introspect", idp.uri()),
            })))
            .mount(&idp)
            .await;
        for (token, login, groups) in [
            (ALICE, "alice", &["release_team"][..]),
            (BOB, "bob", &[][..]),
            (ADMIN, "admin", &["site-admins"][..]),
        ] {
            Mock::given(method("POST"))
                .and(path("/introspect"))
                .and(body_string_contains(format!("token={token}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "active": true,
                    "sub": format!("subject-{login}"),
                    "preferred_username": login,
                    "groups": groups,
                })))
                .mount(&idp)
                .await;
        }

        (idp, config(&issuer, ring))
    }

    pub fn db(&self) -> &Db {
        self.db.db()
    }

    #[allow(
        dead_code,
        reason = "shared with tests that do not publish Layer snapshots"
    )]
    pub fn store(&self) -> &TestSourceStore {
        &self.store
    }

    pub fn replica(&self, config: &ApiConfig) -> Api {
        source_replica(config, self.db(), &self.store)
    }

    /// Resolve the same account through the XML API before opening a browser session.
    pub async fn session(&self, token: &str) -> String {
        self.call(Method::GET, "/source", Some(token), "")
            .await
            .assert_status(StatusCode::OK);
        let login = token
            .strip_prefix("source-")
            .expect("source fixture bearer");
        ui_session::cookie(self.db().pool(), login).await
    }

    pub async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: impl Into<Body>,
    ) -> TestResponse {
        Self::call_on(&self.router, method, uri, token, body).await
    }

    pub async fn call_on(
        router: &Router,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: impl Into<Body>,
    ) -> TestResponse {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        Self::send_to(router, request.body(body.into()).expect("HTTP request")).await
    }

    pub async fn send_raw(&self, request: Request<Body>) -> axum::response::Response {
        raw_response(&self.router, request).await
    }

    pub async fn send(&self, request: Request<Body>) -> TestResponse {
        Self::send_to(&self.router, request).await
    }

    pub async fn send_to(router: &Router, request: Request<Body>) -> TestResponse {
        let context = format!("{} {}", request.method(), request.uri());
        let (parts, body) = raw_response(router, request).await.into_parts();
        let body = to_bytes(body, 1 << 20)
            .await
            .expect("read API response body");
        TestResponse {
            status: parts.status,
            headers: parts.headers,
            body,
            context,
        }
    }

    pub async fn close(self) {
        let Self {
            router,
            idp,
            store,
            db,
        } = self;
        drop((router, idp, store));
        db.close().await;
    }
}

fn source_replica(config: &ApiConfig, db: &Db, store: &TestSourceStore) -> Api {
    let sources = Arc::new(
        BackendSourceService::connect(db.clone(), store.token_path())
            .expect("connect to the real source store"),
    );
    Api::new(config, db.pool().clone(), None, sources.clone())
        .expect("assemble source API with test services")
        .with_layers(sources)
        .with_source_service_wakeups(db)
}

async fn raw_response(router: &Router, request: Request<Body>) -> axum::response::Response {
    router
        .clone()
        .oneshot(request)
        .await
        .expect("infallible API router")
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    context: String,
}

impl TestResponse {
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("UTF-8 API response")
    }

    /// Parse a create receipt without dumping the credential on failure.
    pub fn issued_trigger_token(&self) -> (i64, String) {
        assert_eq!(self.status, StatusCode::OK, "{}", self.context);
        assert!(self.headers[header::CONTENT_TYPE] == API_XML);
        assert!(self.headers[header::CACHE_CONTROL] == "no-store");
        let receipt: ApiStatus = model_xml::from_str_strict(self.text())
            .unwrap_or_else(|_| panic!("{}: invalid token create receipt", self.context));
        assert_eq!(receipt.code, "ok");
        let mut id = None;
        let mut token = None;
        for item in receipt.items {
            if let StatusItem::Data(data) = item {
                match data.name.as_str() {
                    "id" => {
                        let parsed = data
                            .value
                            .parse::<i64>()
                            .ok()
                            .filter(|&id| id > 0)
                            .expect("positive token ID");
                        assert!(id.replace(parsed).is_none(), "duplicate token ID");
                    }
                    "token" => {
                        assert!(token.replace(data.value).is_none(), "duplicate token value")
                    }
                    _ => panic!("unexpected data in token create receipt"),
                }
            }
        }
        (
            id.expect("token ID"),
            token
                .filter(|token| !token.is_empty())
                .expect("issued token"),
        )
    }

    pub fn assert_status(&self, expected: StatusCode) {
        assert_eq!(
            self.status,
            expected,
            "{}: {}",
            self.context,
            String::from_utf8_lossy(&self.body)
        );
    }

    pub fn assert_api_xml(&self, status: StatusCode, schema: &str) {
        self.assert_response_type(status, API_XML);
        xml::validate(&self.body, schema);
    }

    pub fn assert_backend_xml(&self, status: StatusCode, schema: &str) {
        self.assert_response_type(status, BACKEND_XML);
        xml::validate(&self.body, schema);
    }

    pub fn assert_api_wire_xml(&self, status: StatusCode) {
        self.assert_response_type(status, API_XML);
        xml::well_formed(&self.body);
    }

    pub fn assert_backend_wire_xml(&self, status: StatusCode) {
        self.assert_response_type(status, BACKEND_XML);
        xml::well_formed(&self.body);
    }

    fn assert_response_type(&self, status: StatusCode, content_type: &str) {
        self.assert_status(status);
        assert_eq!(
            self.headers[header::CONTENT_TYPE],
            content_type,
            "{}",
            self.context
        );
    }

    pub fn assert_error(&self, status: StatusCode, code: &str) {
        self.rails_error(status, code);
    }

    pub fn assert_error_summary(&self, status: StatusCode, code: &str, summary: &str) {
        let response = self.rails_error(status, code);
        self.assert_only_summary(&response.items, summary);
    }

    /// Checks the API's XML wrapper for a rescued backend error.
    pub fn assert_rescued_backend_error(&self, status: StatusCode, summary: &str) {
        self.assert_response_type(status, API_XML);
        assert_eq!(
            self.headers.get("x-opensuse-errorcode"),
            None,
            "{}: rescued backend error must not carry X-Opensuse-Errorcode",
            self.context
        );
        let response: ApiStatus =
            model_xml::from_str_strict(self.text()).expect("strict OBS backend error status");
        assert_eq!(
            response.code,
            status.as_u16().to_string(),
            "{}",
            self.context
        );
        assert_eq!(
            response.origin.as_deref(),
            Some("backend"),
            "{}",
            self.context
        );
        self.assert_only_summary(&response.items, summary);
    }

    fn assert_only_summary(&self, items: &[StatusItem], summary: &str) {
        assert!(
            matches!(items, [StatusItem::Summary(actual)] if actual == summary),
            "{}: expected only summary {summary:?}, got {}",
            self.context,
            self.text()
        );
    }

    pub fn assert_backend_error(&self, status: StatusCode, summary: &str) {
        self.assert_backend_xml(status, "status.rng");
        assert!(
            !self.headers.contains_key("x-opensuse-errorcode"),
            "{}: backend error must not carry X-Opensuse-Errorcode",
            self.context
        );
        let code = status.as_u16().to_string();
        let response = self.assert_status_body(&code);
        let [StatusItem::Summary(actual), StatusItem::Details(details)] = response.items.as_slice()
        else {
            panic!(
                "{}: expected backend summary and details, got {}",
                self.context,
                self.text()
            );
        };
        assert_eq!(actual, summary, "{}", self.context);
        assert_eq!(details, &format!("{code} {summary}"), "{}", self.context);
    }

    fn rails_error(&self, status: StatusCode, code: &str) -> ApiStatus {
        self.assert_api_xml(status, "status.rng");
        assert_eq!(
            self.headers["x-opensuse-errorcode"], code,
            "{}",
            self.context
        );
        self.assert_status_body(code)
    }

    pub fn assert_ok(&self) {
        self.assert_ok_receipt(API_XML, API_OK);
    }

    pub fn assert_backend_ok(&self) {
        self.assert_ok_receipt(BACKEND_XML, BACKEND_OK);
    }

    fn assert_ok_receipt(&self, content_type: &str, expected: &[u8]) {
        self.assert_response_type(StatusCode::OK, content_type);
        assert_eq!(
            self.body.as_ref(),
            expected,
            "{}: {:?}",
            self.context,
            String::from_utf8_lossy(&self.body)
        );
    }

    fn assert_status_body(&self, code: &str) -> ApiStatus {
        let response: ApiStatus = model_xml::from_str(self.text()).expect("OBS status");
        assert_eq!(response.code, code, "{}", self.context);
        response
    }
}

fn config(issuer: &str, ring: Option<TriggerRing<'_>>) -> ApiConfig {
    let dir = tempfile::tempdir().expect("isolated API config directory");
    let secret = dir.path().join("introspection-secret");
    fs::write(&secret, "local-test-credential").expect("write fixture introspection secret");
    let keys = dir.path().join("session-keys");
    fs::write(&keys, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("write fixture session key ring");
    let mut trigger_config = String::new();
    if let Some(TriggerRing { active, keys }) = ring {
        writeln!(
            trigger_config,
            "trigger_tokens:\n  active_kid: '{active}'\n  keys:"
        )
        .expect("write trigger key ring settings");
        for (kid, material) in keys {
            let path = dir.path().join(format!("trigger-{kid}"));
            fs::write(&path, STANDARD.encode(material)).expect("write fixture trigger key");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("set fixture trigger key permissions");
            writeln!(
                trigger_config,
                "    - kid: '{kid}'\n      key_file: '{}'",
                path.display()
            )
            .expect("write trigger key entry");
        }
    }
    let config_file = dir.path().join("api.yaml");
    fs::write(
        &config_file,
        format!(
            "\
database: {{url: 'postgres://unused@localhost/unused'}}
redis: {{url: 'redis://localhost:6379'}}
public:
  domain_mode: single
  api_url: 'https://api.example.test'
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
    admin: [site-admins]
  introspection:
    client_id: local-test
    client_secret_file: '{}'
  web_client:
    client_id: source-ui
    client_secret_file: '{}'
    scopes: [openid]
    session_keys_file: '{}'
{trigger_config}",
            secret.display(),
            secret.display(),
            keys.display()
        ),
    )
    .expect("write source test config");
    let mut config: ApiConfig = obsr_config::load(&LoadOptions {
        file: FileSource::Path(config_file),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .expect("load source test config");
    config.api.max_body_size = NonZeroUsize::new(XML_BODY_LIMIT).expect("nonzero test limit");
    config
}
