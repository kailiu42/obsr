#[path = "support/backend.rs"]
mod backend;
#[path = "mcp/bridge.rs"]
mod bridge;

use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use axum::{Router, body::Body, http::Request};
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_api::Api;
use obsr_backend::{source::BackendSourceService, testing::TestSourceStore};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::{
    auth::users::{OidcIdentity, PgUsers, Suspension, UserProfile, UserRepository},
    testing::TestDb,
};
use obsr_model::types::GlobalRole;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use reqwest::{Certificate, Client, Identity, Response, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tower::ServiceExt as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const RW_AUDIENCE: &str = "https://mcp.example.test";
const RO_AUDIENCE: &str = "https://mcp.example.test/readonly";
const PUBLIC_AUDIENCE: &str = "obsr-api";
const RW_PRINCIPAL: &str = "/internal/mcp/v1/rw/principal";
const RO_PRINCIPAL: &str = "/internal/mcp/v1/ro/principal";
const RO_ABOUT: &str = "/internal/mcp/v1/ro/instance/about";
const ALICE: &str = "alice-subject";
const MACHINE: &str = "builder-subject";
const KID: &str = "mcp-fixture-key";

struct Fixture {
    url: String,
    tls: TlsFiles,
    public: Router,
    alice_id: i64,
    db: TestDb,
    issuer: String,
    key: EcdsaKeyPair,
    _idp: MockServer,
    listener: JoinHandle<anyhow::Result<()>>,
    _store: Option<TestSourceStore>,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_source_store(false).await
    }

    async fn start_with_source_store(real: bool) -> Self {
        let key = signing_key();
        let (idp, issuer) = idp(&key).await;
        let tls = TlsFiles::new();
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let mut tx = pool.begin().await.expect("begin identity fixture");
        let alice = PgUsers
            .login_upsert(
                &mut tx,
                OidcIdentity {
                    issuer: &issuer,
                    subject: ALICE,
                },
                &"alice".parse().expect("Alice login"),
                UserProfile::default(),
            )
            .await
            .expect("seed Alice's identity");
        PgUsers
            .login_upsert(
                &mut tx,
                OidcIdentity {
                    issuer: &issuer,
                    subject: MACHINE,
                },
                &"builder".parse().expect("builder login"),
                UserProfile::default(),
            )
            .await
            .expect("seed machine identity");
        tx.commit().await.expect("commit identity fixture");

        let store = if real {
            Some(TestSourceStore::start(db.db()).await)
        } else {
            None
        };
        let sources = store.as_ref().map_or_else(
            || backend::sources(&db),
            |store| {
                Arc::new(
                    BackendSourceService::connect(db.db().clone(), store.token_path())
                        .expect("connect to real source store"),
                )
            },
        );
        let api = Api::new(&tls.config(&issuer), pool.clone(), None, sources.clone())
            .expect("assemble API")
            .with_layers(sources);
        let listener = api
            .bind_mcp_listener()
            .await
            .expect("bind MCP mTLS")
            .expect("configured MCP listener");
        let url = format!("https://{}", listener.local_addr().expect("MCP address"));
        Self {
            url,
            tls,
            public: api.router(),
            alice_id: alice.id,
            db,
            issuer,
            key,
            _idp: idp,
            listener: tokio::spawn(listener.serve(tokio_util::sync::CancellationToken::new())),
            _store: store,
        }
    }

    fn claims(&self, audience: Value) -> Value {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        json!({
            "iss": self.issuer,
            "sub": ALICE,
            "aud": audience,
            "iat": now - 1,
            "exp": now + 600,
            "azp": "obsr-test-client",
            "preferred_username": "alice",
            "typ": "Bearer",
        })
    }

    fn token(&self, audience: Value) -> String {
        sign(&self.key, &self.claims(audience))
    }

    async fn read(&self, client: &Client, route: &str, token: &str) -> Response {
        let response = client
            .get(format!("{}{route}", self.url))
            .bearer_auth(token)
            .send()
            .await
            .expect("internal MCP response");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        response
    }

    async fn set_roles(&self, roles: &[GlobalRole]) {
        let mut tx = self
            .db
            .db()
            .pool()
            .begin()
            .await
            .expect("begin role change");
        PgUsers
            .replace_global_roles(&mut tx, self.alice_id, roles)
            .await
            .expect("replace Alice's roles");
        tx.commit().await.expect("commit role change");
    }

    async fn suspend_alice(&self) {
        let mut tx = self.db.db().pool().begin().await.expect("begin suspension");
        PgUsers
            .set_suspended(&mut tx, self.alice_id, Suspension::Suspend)
            .await
            .expect("suspend Alice");
        tx.commit().await.expect("commit suspension");
    }
}

#[tokio::test]
async fn source_reads_pin_chunks_and_do_not_write_even_when_expanding_a_link() {
    let fixture = Fixture::start_with_source_store(true).await;
    let public = fixture.token(json!(PUBLIC_AUDIENCE));
    for (uri, body) in [
        ("/source/home:alice:mcp/_meta", "<project/>"),
        ("/source/home:alice:mcp/base/_meta", "<package/>"),
        ("/source/home:alice:mcp/base/note", "first revision\n"),
        ("/source/home:alice:mcp/linked/_meta", "<package/>"),
        (
            "/source/home:alice:mcp/linked/_link",
            r#"<link package="base"/>"#,
        ),
        // Change the floating base after the link write, so the first MCP read
        // needs an expansion that no commit has materialized.
        ("/source/home:alice:mcp/base/note", "pinned revision\n"),
        (
            "/source/home:alice:mcp/base/note?rev=upload",
            "upload revision\n",
        ),
    ] {
        let response = fixture
            .public
            .clone()
            .oneshot(
                Request::put(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {public}"))
                    .body(Body::from(body))
                    .expect("seed source request"),
            )
            .await
            .expect("seed source response");
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }
    let pool = fixture.db.db().pool();
    sqlx::raw_sql(r#"
        CREATE FUNCTION mcp_reject_business_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'unexpected business DML: %.%', TG_TABLE_NAME, TG_OP; END $$;
        DO $$
        DECLARE relation record;
        BEGIN
            FOR relation IN
                SELECT c.relname FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
                WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
            LOOP
                EXECUTE format(
                    'CREATE TRIGGER mcp_assert_read_only BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
                    ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION mcp_reject_business_write()', relation.relname);
            END LOOP;
        END $$;
    "#).execute(pool).await.expect("install test-only DML guard");

    let client = fixture.tls.client(Some(fixture.tls.identity()));
    for (mode, audience) in [("ro", RO_AUDIENCE), ("rw", RW_AUDIENCE)] {
        let token = fixture.token(json!(audience));
        let route = format!(
            "{}/internal/mcp/v1/{mode}/read/obsr_source_read",
            fixture.url
        );
        let get = |action: &str, query: &[(&str, &str)]| {
            let mut url = reqwest::Url::parse(&format!("{route}/{action}")).expect("fixture URL");
            url.query_pairs_mut().extend_pairs(query);
            client.get(url).bearer_auth(&token)
        };
        let target = [("project", "home:alice:mcp"), ("package", "linked")];
        let listing = get("directory", &[target[0], target[1], ("expand", "true")])
            .send()
            .await
            .expect("expanded listing");
        assert_eq!(listing.status(), StatusCode::OK);
        assert!(
            listing.json::<Value>().await.expect("directory envelope")["data"]["text"]
                .as_str()
                .expect("directory XML")
                .contains("note")
        );

        for (action, query) in [
            (
                "diff",
                vec![
                    target[0],
                    target[1],
                    ("oproject", "home:alice:mcp"),
                    ("opackage", "base"),
                    ("orev", "1"),
                    ("expand", "true"),
                ],
            ),
            ("linkdiff", vec![target[0], target[1]]),
        ] {
            let diff = get(action, &query)
                .send()
                .await
                .expect("pure diff response");
            assert_eq!(diff.status(), StatusCode::OK, "{action}");
        }

        let path = [target[0], target[1], ("file", "note"), ("expand", "true")];
        let meta = get("get_file", &path)
            .send()
            .await
            .expect("source file metadata");
        assert_eq!(meta.status(), StatusCode::OK);
        let meta: Value = meta.json().await.expect("versioned file metadata");
        let id = meta["data"]["id"].as_str().expect("download handle");
        let mut query = path.to_vec();
        query.extend([
            ("handle", id),
            ("offset", "7"),
            ("length", "8"),
            ("encoding", "base64"),
        ]);
        let chunk = get("get_file", &query)
            .send()
            .await
            .expect("versioned source chunk");
        assert_eq!(chunk.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(chunk.headers()[header::CONTENT_RANGE], "bytes 7-14/16");
        let chunk: Value = chunk.json().await.expect("chunk envelope");
        assert_eq!(chunk["data"]["base64"], BASE64_STANDARD.encode("revision"));
        for (selector, expected) in [
            (
                vec![("package", "base"), ("file", "note"), ("rev", "latest")],
                "pi",
            ),
            (
                vec![("package", "base"), ("file", "note"), ("rev", "upload")],
                "up",
            ),
            (vec![("package", "linked"), ("file", "_link")], "<l"),
        ] {
            let mut params = Vec::from([target[0]]);
            params.extend(selector);
            let meta = get("get_source_file", &params)
                .send()
                .await
                .expect("stored source metadata");
            assert_eq!(meta.status(), StatusCode::OK, "{params:?}");
            let meta: Value = meta.json().await.expect("stored source envelope");
            assert_eq!(meta["data"]["range_supported"], true);
            params.extend([
                (
                    "handle",
                    meta["data"]["id"].as_str().expect("stored source handle"),
                ),
                ("length", "2"),
                ("encoding", "base64"),
            ]);
            let chunk = get("get_source_file", &params)
                .send()
                .await
                .expect("stored source chunk");
            assert_eq!(chunk.status(), StatusCode::PARTIAL_CONTENT, "{params:?}");
            let chunk: Value = chunk.json().await.expect("stored source chunk envelope");
            assert_eq!(chunk["data"]["base64"], BASE64_STANDARD.encode(expected));
            params.push(("offset", "1048576"));
            assert_eq!(
                get("get_source_file", &params)
                    .send()
                    .await
                    .expect("out-of-bounds chunk")
                    .status(),
                StatusCode::RANGE_NOT_SATISFIABLE,
            );
        }
        let wrong_mode = if mode == "ro" { "rw" } else { "ro" };
        let wrong_audience = if mode == "ro" {
            RW_AUDIENCE
        } else {
            RO_AUDIENCE
        };
        let mut other = reqwest::Url::parse(&format!(
            "{}/internal/mcp/v1/{wrong_mode}/read/obsr_source_read/get_file",
            fixture.url
        ))
        .expect("other audience URL");
        other.query_pairs_mut().extend_pairs(&query);
        let rejected = client
            .get(other)
            .bearer_auth(fixture.token(json!(wrong_audience)))
            .send()
            .await
            .expect("cross-audience handle rejection");
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

struct TlsFiles {
    dir: TempDir,
    ca: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    foreign_identity: Identity,
}

impl TlsFiles {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp TLS directory");
        let (ca, server_issuer) = authority();
        let (client_ca, client_issuer) = authority();
        let (_, foreign_issuer) = authority();
        let (cert, key) = leaf(&server_issuer, ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = leaf(&client_issuer, ExtendedKeyUsagePurpose::ClientAuth);
        let (foreign_cert, foreign_key) =
            leaf(&foreign_issuer, ExtendedKeyUsagePurpose::ClientAuth);
        for (file, pem) in [
            ("ca.pem", ca),
            ("client-ca.pem", client_ca),
            ("server.pem", cert),
            ("server-key.pem", key),
            ("client.pem", client_cert),
            ("client-key.pem", client_key),
        ] {
            fs::write(dir.path().join(file), pem).expect("write TLS fixture");
        }
        Self {
            ca: dir.path().join("ca.pem"),
            client_cert: dir.path().join("client.pem"),
            client_key: dir.path().join("client-key.pem"),
            foreign_identity: Identity::from_pem(
                format!("{foreign_cert}\n{foreign_key}").as_bytes(),
            )
            .expect("load unrelated client identity"),
            dir,
        }
    }

    fn config(&self, issuer: &str) -> ApiConfig {
        let file = self.dir.path().join("api.yaml");
        let cursor_keys = self.dir.path().join("cursor.keys");
        fs::write(&cursor_keys, BASE64_STANDARD.encode([0xC2; 32])).expect("write fake cursor key");
        fs::set_permissions(&cursor_keys, fs::Permissions::from_mode(0o400))
            .expect("set cursor key permissions");
        fs::write(
            &file,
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
  audiences: [{PUBLIC_AUDIENCE}]
  clock_skew: '0s'
  jwks_cache_ttl: '10m'
  client_logins: {{obsr-builder: builder}}
mcp:
  listen: '127.0.0.1:0'
  resource: '{RW_AUDIENCE}'
  cert_file: '{}'
  key_file: '{}'
  client_ca_file: '{}'
  cursor_keys_file: '{}'
",
                self.dir.path().join("server.pem").display(),
                self.dir.path().join("server-key.pem").display(),
                self.dir.path().join("client-ca.pem").display(),
                cursor_keys.display(),
            ),
        )
        .expect("write API fixture configuration");
        obsr_config::load(&LoadOptions {
            file: FileSource::Path(file),
            env: EnvSource::None,
            ..LoadOptions::default()
        })
        .expect("load API fixture configuration")
    }

    fn identity(&self) -> Identity {
        let cert = fs::read_to_string(&self.client_cert).expect("read client fixture certificate");
        let key = fs::read_to_string(&self.client_key).expect("read client fixture key");
        Identity::from_pem(format!("{cert}\n{key}").as_bytes()).expect("load workload identity")
    }

    fn client(&self, identity: Option<Identity>) -> Client {
        let ca = fs::read(&self.ca).expect("read fixture root");
        let mut client = Client::builder()
            .tls_certs_only([Certificate::from_pem(&ca).expect("parse fixture root")])
            .no_proxy()
            .timeout(Duration::from_secs(5));
        if let Some(identity) = identity {
            client = client.identity(identity);
        }
        client.build().expect("build HTTPS fixture client")
    }
}

fn authority() -> (String, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate().expect("generate fixture CA key");
    let cert = params.self_signed(&key).expect("self-sign fixture CA");
    (cert.pem(), Issuer::new(params, key))
}

fn leaf(issuer: &Issuer<'_, KeyPair>, usage: ExtendedKeyUsagePurpose) -> (String, String) {
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("encode loopback SAN");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate().expect("generate fixture leaf key");
    let cert = params.signed_by(&key, issuer).expect("sign fixture leaf");
    (cert.pem(), key.serialize_pem())
}

async fn idp(key: &EcdsaKeyPair) -> (MockServer, String) {
    let server = MockServer::start().await;
    let issuer = format!("{}/realm", server.uri());
    Mock::given(method("GET"))
        .and(path("/realm/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "jwks_uri": format!("{}/jwks", server.uri()),
        })))
        .mount(&server)
        .await;
    let point = key.public_key().as_ref();
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "kid": KID,
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "x": BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": BASE64_URL_SAFE_NO_PAD.encode(&point[33..]),
            }],
        })))
        .mount(&server)
        .await;
    (server, issuer)
}

fn signing_key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("generate fixture JWT key")
}

fn sign(key: &EcdsaKeyPair, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD
            .encode(json!({"alg": "ES256", "kid": KID, "typ": "JWT"}).to_string()),
        BASE64_URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("sign fixture JWT");
    format!("{input}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature))
}

#[tokio::test]
async fn listener_requires_workload_mtls_and_exposes_only_exact_reads() {
    let fixture = Fixture::start().await;
    let token = fixture.token(json!(RO_AUDIENCE));
    let url = format!("{}{RO_PRINCIPAL}", fixture.url);
    for (name, identity) in [
        ("no client certificate", None),
        (
            "untrusted client certificate",
            Some(fixture.tls.foreign_identity.clone()),
        ),
    ] {
        let response = fixture
            .tls
            .client(identity)
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await;
        assert!(
            response.is_err(),
            "{name} must not receive an HTTP response"
        );
    }

    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let response = fixture.read(&client, RO_PRINCIPAL, &token).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.expect("principal JSON"),
        json!({"subject_id": fixture.alice_id, "admin": false, "dev_allowed": false})
    );
    let about = fixture.read(&client, RO_ABOUT, &token).await;
    assert_eq!(about.status(), StatusCode::OK);
    assert_eq!(
        about.json::<Value>().await.expect("about JSON")["revision"],
        "2.10.50"
    );

    for route in [
        "/about",
        "/internal/mcp/v1/ro/%70rincipal",
        "/internal/mcp/v1/ro/principal/",
    ] {
        let response = client
            .get(format!("{}{route}", fixture.url))
            .bearer_auth(&token)
            .send()
            .await
            .expect("unsupported route response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{route}");
    }
    let post = client
        .post(&url)
        .bearer_auth(&token)
        .send()
        .await
        .expect("POST response");
    assert_eq!(post.status(), StatusCode::NOT_FOUND);
    let query = fixture
        .read(&client, &format!("{RO_PRINCIPAL}?view=all"), &token)
        .await;
    assert_eq!(query.status(), StatusCode::BAD_REQUEST);
    for (name, value) in [
        ("cookie", "session=ignored"),
        ("x-http-method-override", "POST"),
    ] {
        let response = client
            .get(&url)
            .bearer_auth(&token)
            .header(name, value)
            .send()
            .await
            .expect("rejected header response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
    }

    let public = fixture
        .public
        .clone()
        .oneshot(
            Request::get(RO_PRINCIPAL)
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", fixture.token(json!(PUBLIC_AUDIENCE))),
                )
                .body(Body::empty())
                .expect("public router request"),
        )
        .await
        .expect("public router response");
    assert_eq!(public.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn business_reads_use_the_same_read_allowlist_on_both_audiences() {
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    for (mode, audience) in [("rw", RW_AUDIENCE), ("ro", RO_AUDIENCE)] {
        let token = fixture.token(json!(audience));
        let prefix = format!("/internal/mcp/v1/{mode}/read");
        let about = format!("{prefix}/obsr_instance_read/about");
        let response = fixture.read(&client, &about, &token).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.json::<Value>().await.expect("read envelope");
        assert_eq!(body["data"]["title"], "Open Build Service API");
        assert_eq!(body["truncated"], false);
        for (suffix, status) in [
            ("obsr_project_write/create", StatusCode::NOT_FOUND),
            ("obsr_source_read/unknown", StatusCode::NOT_FOUND),
            (
                "obsr_instance_read/about?cmd=write",
                StatusCode::BAD_REQUEST,
            ),
            (
                "obsr_instance_read/about?page_limit=1&page_limit=2",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let route = format!("{prefix}/{suffix}");
            assert_eq!(fixture.read(&client, &route, &token).await.status(), status);
        }
        let denied = fixture
            .read(
                &client,
                &format!("{prefix}/obsr_project_read/get_project?project=DoesNotExist"),
                &token,
            )
            .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn signed_access_tokens_are_bound_to_one_resource() {
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    for (route, expected, other) in [
        (RW_PRINCIPAL, RW_AUDIENCE, RO_AUDIENCE),
        (RO_PRINCIPAL, RO_AUDIENCE, RW_AUDIENCE),
    ] {
        assert_eq!(
            fixture
                .read(&client, route, &fixture.token(json!([expected])))
                .await
                .status(),
            StatusCode::OK
        );
        for invalid in [
            json!(other),
            json!(PUBLIC_AUDIENCE),
            json!([expected, other]),
            json!([expected, expected]),
            json!([expected, PUBLIC_AUDIENCE]),
        ] {
            let label = invalid.to_string();
            let response = fixture.read(&client, route, &fixture.token(invalid)).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "audience {label}"
            );
        }

        let url = format!("{}{route}", fixture.url);
        let missing = client.get(url).send().await.expect("anonymous response");
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let claims = fixture.claims(json!(expected));
        let invalid_signature = sign(&signing_key(), &claims);
        assert_eq!(
            fixture
                .read(&client, route, &invalid_signature)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (claim, value) in [
            ("iss", json!("https://other.example.test")),
            ("exp", json!(1)),
            ("typ", json!("ID")),
            ("typ", json!("Refresh")),
            ("typ", Value::Null),
        ] {
            let mut invalid = claims.clone();
            if value.is_null() {
                invalid
                    .as_object_mut()
                    .expect("fixture claims")
                    .remove(claim);
            } else {
                invalid[claim] = value;
            }
            let response = fixture
                .read(&client, route, &sign(&fixture.key, &invalid))
                .await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "invalid {claim}"
            );
        }
    }

    for (audience, status) in [
        (json!(PUBLIC_AUDIENCE), StatusCode::OK),
        (json!(RO_AUDIENCE), StatusCode::UNAUTHORIZED),
        (json!(RW_AUDIENCE), StatusCode::UNAUTHORIZED),
        (
            json!([PUBLIC_AUDIENCE, RO_AUDIENCE]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            json!([PUBLIC_AUDIENCE, RW_AUDIENCE]),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let response = fixture
            .public
            .clone()
            .oneshot(
                Request::get("/group")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", fixture.token(audience)),
                    )
                    .body(Body::empty())
                    .expect("public request"),
            )
            .await
            .expect("public response");
        assert_eq!(response.status(), status);
    }
}

#[tokio::test]
async fn machine_client_mapping_must_match_the_bound_account() {
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let mut claims = fixture.claims(json!(RO_AUDIENCE));
    claims["azp"] = json!("obsr-builder");
    let response = fixture
        .read(&client, RO_PRINCIPAL, &sign(&fixture.key, &claims))
        .await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "Alice is not the builder"
    );

    claims["sub"] = json!(MACHINE);
    let response = fixture
        .read(&client, RO_PRINCIPAL, &sign(&fixture.key, &claims))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.expect("machine principal JSON");
    assert_ne!(body["subject_id"], fixture.alice_id);
    assert_eq!(body["admin"], false);

    claims["azp"] = json!("obsr-test-client");
    let response = fixture
        .read(&client, RO_PRINCIPAL, &sign(&fixture.key, &claims))
        .await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "builder is a machine account"
    );
}

#[tokio::test]
async fn authorization_observes_current_database_state_without_provisioning() {
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let routes = [(RO_PRINCIPAL, ro.as_str()), (RW_PRINCIPAL, rw.as_str())];

    let mut unknown = fixture.claims(json!(RO_AUDIENCE));
    unknown["sub"] = json!("unmapped-subject");
    unknown["preferred_username"] = json!("unmapped");
    let response = fixture
        .read(&client, RO_PRINCIPAL, &sign(&fixture.key, &unknown))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let mut conn = fixture
        .db
        .db()
        .pool()
        .acquire()
        .await
        .expect("check identity store");
    assert!(
        PgUsers
            .get_by_login(&mut conn, &"unmapped".parse().expect("unmapped login"))
            .await
            .expect("read unmapped login")
            .is_none(),
        "an MCP request must not create a user"
    );
    drop(conn);

    for (roles, admin) in [(&[GlobalRole::Admin][..], true), (&[][..], false)] {
        fixture.set_roles(roles).await;
        for (route, token) in routes {
            let response = fixture.read(&client, route, token).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.json::<Value>().await.expect("principal JSON")["admin"],
                admin
            );
        }
    }
    fixture.suspend_alice().await;
    for (route, token) in routes.into_iter().chain([(RO_ABOUT, ro.as_str())]) {
        assert_eq!(
            fixture.read(&client, route, token).await.status(),
            StatusCode::FORBIDDEN,
            "{route}"
        );
    }
}
