#[path = "mcp/admin_writes.rs"]
mod admin_writes;
#[path = "support/backend.rs"]
mod backend;
#[path = "mcp/bridge.rs"]
mod bridge;
#[path = "mcp/build_writes.rs"]
mod build_writes;
#[path = "mcp/conditional.rs"]
mod conditional;
#[path = "mcp/dev_diagnostics.rs"]
mod dev_diagnostics;
#[path = "mcp/diagnostics.rs"]
mod diagnostics;
#[path = "mcp/handoffs.rs"]
mod handoffs;
#[path = "mcp/key_writes.rs"]
mod key_writes;
#[path = "mcp/request_events.rs"]
mod request_events;
#[path = "mcp/source_writes.rs"]
mod source_writes;
#[path = "support/ui_session.rs"]
mod ui_session;
#[path = "mcp/uploads.rs"]
mod uploads;
#[path = "mcp/writes.rs"]
mod writes;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request},
    response::Response as PublicResponse,
};
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_api::Api;
use obsr_backend::{
    Backend,
    source::BackendSourceService,
    testing::{TestLayerCommit, TestLayerFile, TestSourceStore},
};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::{
    auth::users::{OidcIdentity, PgUsers, Suspension, UserProfile, UserRepository},
    redis::Redis,
    source::{
        revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry},
        services::{self, Outcome, Receipt, RunSelector, RunState},
    },
    storage::{PgStorageShards, StorageShardRepository},
    tasks::PgTaskQueue,
    testing::TestDb,
};
use obsr_model::types::{GlobalRole, Md5, Sha256};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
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
    Mock, MockServer, Request as MockRequest, ResponseTemplate,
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
    idp: FakeIdp,
    listener: JoinHandle<anyhow::Result<()>>,
    store: Option<TestSourceStore>,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_source_store(false).await
    }

    async fn start_with_source_store(real: bool) -> Self {
        Self::start_on(TestDb::start().await, real, None, |api, _| api).await
    }

    async fn start_with_diagnostics() -> Self {
        Self::start_on(TestDb::start().await, false, None, |api, db| {
            let backend = Backend::connect(db.db().clone(), "unused").expect("diagnostics backend");
            api.with_diagnostics_backend(Arc::new(backend), db.db())
        })
        .await
    }

    async fn start_on(
        db: TestDb,
        real_source: bool,
        redis: Option<Redis>,
        configure: impl FnOnce(Api, &TestDb) -> Api,
    ) -> Self {
        Self::start_with_config(db, real_source, redis, "", configure).await
    }

    async fn start_with_config(
        db: TestDb,
        real_source: bool,
        redis: Option<Redis>,
        mcp_yaml: &str,
        configure: impl FnOnce(Api, &TestDb) -> Api,
    ) -> Self {
        let key = signing_key();
        let (idp, issuer) = FakeIdp::start(&key).await;
        let tls = TlsFiles::new();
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

        let store = if real_source {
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
        let api = configure(
            Api::new(
                &tls.config(&issuer, mcp_yaml),
                pool.clone(),
                redis,
                sources.clone(),
            )
            .expect("assemble API")
            .with_layers(sources),
            &db,
        );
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
            idp,
            listener: tokio::spawn(listener.serve(tokio_util::sync::CancellationToken::new())),
            store,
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
        self.set_alice_suspension(Suspension::Suspend).await;
    }

    async fn set_alice_suspension(&self, suspension: Suspension) {
        let mut tx = self.db.db().pool().begin().await.expect("begin suspension");
        PgUsers
            .set_suspended(&mut tx, self.alice_id, suspension)
            .await
            .expect("change Alice's suspension");
        tx.commit().await.expect("commit suspension");
    }

    async fn public_source(&self, method: Method, uri: &str, body: &'static str) -> PublicResponse {
        self.public_source_as(method, uri, body, &self.token(json!(PUBLIC_AUDIENCE)))
            .await
    }

    async fn public_source_as(
        &self,
        method: Method,
        uri: &str,
        body: &'static str,
        token: &str,
    ) -> PublicResponse {
        self.public
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(body))
                    .expect("public source request"),
            )
            .await
            .expect("public source response")
    }

    async fn put_source(&self, uri: &str, body: &'static str) {
        let response = self.public_source(Method::PUT, uri, body).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }

    async fn put_project_as_admin(&self, uri: &str, body: &'static str) {
        // Public authentication synchronizes roles from the OIDC token.
        let mut claims = self.claims(json!(PUBLIC_AUDIENCE));
        claims["sub"] = json!("admin-subject");
        claims["preferred_username"] = json!("admin");
        claims["groups"] = json!(["site-admins"]);
        let response = self
            .public_source_as(Method::PUT, uri, body, &sign(&self.key, &claims))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }

    async fn get_source(&self, uri: &str) -> bytes::Bytes {
        let response = self.public_source(Method::GET, uri, "").await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        to_bytes(response.into_body(), 1024)
            .await
            .expect("public file bytes")
    }
}

struct McpFiles<'a> {
    fixture: &'a Fixture,
    client: Client,
    token: String,
}

impl<'a> McpFiles<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            client: fixture.tls.client(Some(fixture.tls.identity())),
            token: fixture.token(json!(RO_AUDIENCE)),
        }
    }

    async fn handle(&self, params: &[(&str, &str)]) -> String {
        let response = self.get(params, &[]).await;
        assert_eq!(response.status(), StatusCode::OK, "{params:?}");
        let envelope: Value = response.json().await.expect("source metadata envelope");
        envelope["data"]["id"]
            .as_str()
            .expect("source download handle")
            .to_owned()
    }

    async fn chunk(&self, params: &[(&str, &str)], handle: &str, offset: usize) -> Response {
        self.get(
            params,
            &[
                ("handle", handle),
                ("offset", &offset.to_string()),
                ("length", "1024"),
                ("encoding", "base64"),
            ],
        )
        .await
    }

    async fn assert_chunk(
        &self,
        params: &[(&str, &str)],
        handle: &str,
        offset: usize,
        bytes: &[u8],
    ) {
        let response = self.chunk(params, handle, offset).await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{params:?}");
        let envelope: Value = response.json().await.expect("source chunk envelope");
        assert_eq!(envelope["data"]["base64"], BASE64_STANDARD.encode(bytes));
        assert_eq!(envelope["data"]["byte_offset"], offset);
    }

    async fn get(&self, params: &[(&str, &str)], chunk: &[(&str, &str)]) -> Response {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().copied())
            .extend_pairs(chunk.iter().copied())
            .finish();
        self.fixture
            .read(
                &self.client,
                &format!("/internal/mcp/v1/ro/read/obsr_source_read/get_file?{query}"),
                &self.token,
            )
            .await
    }
}

#[tokio::test]
async fn source_handle_requires_a_visible_root_and_rejects_a_recreated_package() {
    const NOTE: &str = "same file in both package incarnations\n";
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_project_as_admin(
            "/source/VisibleToAll/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    fixture
        .put_source("/source/home:alice:mcp/_meta", "<project/>")
        .await;
    for project in ["VisibleToAll", "home:alice:mcp"] {
        fixture
            .put_source(&format!("/source/{project}/demo/_meta"), "<package/>")
            .await;
        fixture
            .put_source(&format!("/source/{project}/demo/note"), NOTE)
            .await;
    }
    let files = McpFiles::new(&fixture);
    let hidden = [
        ("project", "VisibleToAll"),
        ("package", "demo"),
        ("file", "note"),
    ];
    let removed = [
        ("project", "home:alice:mcp"),
        ("package", "demo"),
        ("file", "note"),
    ];
    let hidden_handle = files.handle(&hidden).await;
    let removed_handle = files.handle(&removed).await;

    fixture
        .put_project_as_admin(
            "/source/VisibleToAll/_meta",
            r#"<project><person userid="builder" role="maintainer"/><access><disable/></access></project>"#,
        )
        .await;
    assert_eq!(
        files.chunk(&hidden, &hidden_handle, 0).await.status(),
        StatusCode::NOT_FOUND
    );

    let package = "/source/home:alice:mcp/demo";
    let response = fixture.public_source(Method::DELETE, package, "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        files.chunk(&removed, &removed_handle, 0).await.status(),
        StatusCode::NOT_FOUND
    );
    fixture
        .put_source("/source/home:alice:mcp/demo/_meta", "<package/>")
        .await;
    fixture
        .put_source("/source/home:alice:mcp/demo/note", NOTE)
        .await;
    let replacement = files.handle(&removed).await;
    files
        .assert_chunk(&removed, &replacement, 0, NOTE.as_bytes())
        .await;
    assert_eq!(
        files.chunk(&removed, &removed_handle, 0).await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn expanded_multibuild_handle_reads_the_last_generated_file() {
    const PLAN: &str = r#"<services><service name="set_version"><param name="version">1</param></service></services>"#;
    const AUTHORED: &str = "<multibuild><flavor>authored</flavor></multibuild>";
    const FIRST: &str = "<multibuild><flavor>a</flavor></multibuild>";
    const LAST: &str = "<multibuild><flavor>z</flavor></multibuild>";
    const WORKER: &str = "mcp-multibuild-worker";

    #[derive(serde::Deserialize)]
    struct WorkerBlob {
        md5: Md5,
        sha256: Sha256,
        size: u64,
    }

    let fixture = Fixture::start_with_source_store(true).await;
    for (uri, body) in [
        ("/source/home:alice:mcp/_meta", "<project/>"),
        ("/source/home:alice:mcp/generated/_meta", "<package/>"),
        ("/source/home:alice:mcp/generated/_multibuild", AUTHORED),
        ("/source/home:alice:mcp/generated/_service", PLAN),
        ("/source/home:alice:mcp/plain/_meta", "<package/>"),
        ("/source/home:alice:mcp/plain/_multibuild", AUTHORED),
    ] {
        fixture.put_source(uri, body).await;
    }

    // Public source PUT cannot write reserved `_service:*` files. Stage the
    // worker's blobs under the exact names that will appear in its receipt.
    let store = fixture.store.as_ref().expect("real source store");
    let pool = fixture.db.db().pool();
    let shard = {
        let mut conn = pool.acquire().await.expect("connect to shard catalog");
        PgStorageShards
            .list(&mut conn)
            .await
            .expect("list shards")
            .into_iter()
            .find(|shard| shard.id == store.shard_id())
            .expect("test source shard")
    };
    let token = fs::read_to_string(store.token_path()).expect("read source store fixture token");
    let storage = Client::builder()
        .no_proxy()
        .build()
        .expect("source store HTTP client");
    let mut outputs = Vec::new();
    for (name, body) in [
        ("_service:z:_multibuild", LAST),
        ("_service:a:_multibuild", FIRST),
    ] {
        let uploaded = storage
            .put(format!(
                "{}/v1/src/home:alice:mcp/generated/{name}",
                shard.internal_url
            ))
            .bearer_auth(token.trim())
            .body(body)
            .send()
            .await
            .expect("stage generated manifest");
        assert_eq!(uploaded.status(), StatusCode::CREATED);
        let WorkerBlob { md5, sha256, size } = uploaded.json().await.expect("blob metadata");
        outputs.push(TreeEntry::File {
            name: name.parse().expect("generated source filename"),
            md5,
            sha256,
            size,
        });
    }

    let mut claims = PgTaskQueue::new(fixture.db.db())
        .claim(services::QUEUE, 1, Duration::from_secs(60), WORKER)
        .await
        .expect("claim queued package service");
    let claim = claims.pop().expect("one runnable package service");
    let id = serde_json::from_value(claim.item.payload["run_id"].clone()).expect("service run ID");
    let mut tx = pool.begin().await.expect("begin settlement");
    let run = services::get(&mut tx, RunSelector::Id(id))
        .await
        .expect("load claimed service run")
        .expect("claimed run exists");
    let mut tree = PgSources
        .get_tree(&mut tx, run.package_id, &run.srcmd5)
        .await
        .expect("read committed package tree")
        .expect("committed package tree exists");
    tree.retain(|entry| entry.name() != "/SERVICE");
    tree.push(TreeEntry::Pseudo {
        kind: PseudoEntry::LService,
        md5: run.srcmd5.as_str().parse().expect("base tree digest"),
    });
    tree.extend(outputs);
    tree.sort_by(|left, right| left.name().cmp(right.name()));
    let state = services::finish(
        &mut tx,
        Receipt {
            run_id: run.id,
            mark: &run.mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: WORKER,
        },
        Outcome::Success(&tree),
    )
    .await
    .expect("settle the claimed run");
    assert_eq!(state, RunState::Succeeded);
    tx.commit().await.expect("publish generated manifests");

    let files = McpFiles::new(&fixture);
    for (package, expected) in [("generated", LAST), ("plain", AUTHORED)] {
        let uri = format!("/source/home:alice:mcp/{package}/_multibuild?expand=1");
        let public = fixture.get_source(&uri).await;
        assert_eq!(public.as_ref(), expected.as_bytes());
        let params = [
            ("project", "home:alice:mcp"),
            ("package", package),
            ("file", "_multibuild"),
            ("expand", "true"),
        ];
        let handle = files.handle(&params).await;
        files.assert_chunk(&params, &handle, 0, &public).await;
        files
            .assert_chunk(&params, &handle, 11, &public[11..])
            .await;
    }
}

#[tokio::test]
async fn project_service_handles_distinguish_current_and_historical_definitions() {
    const URI: &str = "/source/home:alice:mcp/_project/_service";
    const FIRST: &str = r#"<services><service name="set_version"><param name="version">first-version</param></service></services>"#;
    const SECOND: &str = r#"<services><service name="set_version"><param name="version">2</param></service></services>"#;
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_source("/source/home:alice:mcp/_meta", "<project/>")
        .await;
    fixture.put_source(URI, FIRST).await;
    let files = McpFiles::new(&fixture);
    let current = [
        ("project", "home:alice:mcp"),
        ("package", "_project"),
        ("file", "_service"),
    ];
    let historical = [current[0], current[1], current[2], ("rev", "1")];
    let current_handle = files.handle(&current).await;
    let historical_handle = files.handle(&historical).await;
    files
        .assert_chunk(&current, &current_handle, 0, FIRST.as_bytes())
        .await;

    fixture.put_source(URI, SECOND).await;
    for (params, uri, expected) in [
        (current.as_slice(), URI, SECOND),
        (
            historical.as_slice(),
            "/source/home:alice:mcp/_project/_service?rev=1",
            FIRST,
        ),
    ] {
        let public = fixture.get_source(uri).await;
        assert_eq!(public.as_ref(), expected.as_bytes());
        let handle = files.handle(params).await;
        files.assert_chunk(params, &handle, 0, &public).await;
    }
    let tail = FIRST.len() - 1;
    files
        .assert_chunk(
            &historical,
            &historical_handle,
            tail,
            &FIRST.as_bytes()[tail..],
        )
        .await;
    for offset in [0, tail] {
        assert_eq!(
            files
                .chunk(&current, &current_handle, offset)
                .await
                .status(),
            StatusCode::CONFLICT,
            "stale current definition at offset {offset}"
        );
    }
}

#[tokio::test]
async fn yocto_duplicate_names_preserve_literal_percent_escapes_in_source_handles() {
    let fixture = Fixture::start_with_source_store(true).await;
    fixture
        .put_project_as_admin(
            "/source/Layer/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        )
        .await;
    let response = fixture
        .public_source(
            Method::POST,
            "/source/Layer/_yocto?cmd=setrole&role=layer",
            "",
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    fixture
        .put_source(
            "/source/Layer/_meta",
            r#"<project><person userid="alice" role="maintainer"/><repository name="layer"/><scmsync>https://git.example.invalid/recipes.git?subdir=meta#main</scmsync></project>"#,
        )
        .await;
    let file = |path, content| TestLayerFile {
        path,
        content,
        executable: false,
    };
    fixture
        .store
        .as_ref()
        .expect("real source store")
        .publish_layer(
            &"Layer".parse().expect("layer project"),
            &[
                file("meta/conf/layer.conf", b"# fixture layout\n"),
                file("meta/recipes-a/busybox_1.bb", b"recipe\n"),
                file(
                    "meta/recipes-a/busybox_%2F.bbappend",
                    b"first literal escape\n",
                ),
                file(
                    "meta/recipes-b/busybox_%2F.bbappend",
                    b"second literal escape\n",
                ),
            ],
            TestLayerCommit {
                author: "Integration Fixture <fixture@example.invalid>",
                authored_at: time::OffsetDateTime::UNIX_EPOCH,
                message: "duplicate append filenames",
            },
        )
        .await;

    let files = McpFiles::new(&fixture);
    for (name, expected) in [
        (
            "recipes-a%2Fbusybox_%252F.bbappend",
            "first literal escape\n",
        ),
        (
            "recipes-b%2Fbusybox_%252F.bbappend",
            "second literal escape\n",
        ),
    ] {
        let encoded = utf8_percent_encode(name, NON_ALPHANUMERIC);
        let public = fixture
            .get_source(&format!("/source/Layer/busybox/{encoded}"))
            .await;
        assert_eq!(public.as_ref(), expected.as_bytes());
        let params = [("project", "Layer"), ("package", "busybox"), ("file", name)];
        let handle = files.handle(&params).await;
        files.assert_chunk(&params, &handle, 0, &public).await;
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

    fn config(&self, issuer: &str, mcp_yaml: &str) -> ApiConfig {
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
  global_roles:
    admin: [site-admins]
mcp:
  listen: '127.0.0.1:0'
  resource: '{RW_AUDIENCE}'
  cert_file: '{}'
  key_file: '{}'
  client_ca_file: '{}'
  cursor_keys_file: '{}'
{mcp_yaml}",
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
        self.client_builder(identity)
            .build()
            .expect("build HTTPS fixture client")
    }

    fn client_builder(&self, identity: Option<Identity>) -> reqwest::ClientBuilder {
        let ca = fs::read(&self.ca).expect("read fixture root");
        let mut client = Client::builder()
            .tls_certs_only([Certificate::from_pem(&ca).expect("parse fixture root")])
            .no_proxy()
            .timeout(Duration::from_secs(5));
        if let Some(identity) = identity {
            client = client.identity(identity);
        }
        client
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

struct FakeIdp {
    _server: MockServer,
    jwks_unavailable: Arc<AtomicBool>,
}

impl FakeIdp {
    async fn start(key: &EcdsaKeyPair) -> (Self, String) {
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
        let jwks = ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "kid": KID,
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "x": BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": BASE64_URL_SAFE_NO_PAD.encode(&point[33..]),
            }],
        }));
        let jwks_unavailable = Arc::new(AtomicBool::new(false));
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with({
                let jwks_unavailable = Arc::clone(&jwks_unavailable);
                move |_: &MockRequest| {
                    if jwks_unavailable.load(Ordering::Relaxed) {
                        ResponseTemplate::new(503)
                    } else {
                        jwks.clone()
                    }
                }
            })
            .mount(&server)
            .await;
        (
            Self {
                _server: server,
                jwks_unavailable,
            },
            issuer,
        )
    }

    fn jwks_available(&self, available: bool) {
        self.jwks_unavailable.store(!available, Ordering::Relaxed);
    }
}

fn signing_key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("generate fixture JWT key")
}

fn sign(key: &EcdsaKeyPair, claims: &Value) -> String {
    sign_with_kid(key, KID, claims)
}

fn sign_with_kid(key: &EcdsaKeyPair, kid: &str, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD
            .encode(json!({"alg": "ES256", "kid": kid, "typ": "JWT"}).to_string()),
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
async fn role_principal_reads_match_the_browser_for_both_audiences() {
    let fixture = Fixture::start_with_source_store(true).await;
    for (path, document) in [
        (
            "/source/Maintained/_meta",
            r#"<project><person userid="alice" role="maintainer"/></project>"#,
        ),
        ("/source/Visible/_meta", "<project/>"),
        (
            "/source/Visible/maintained/_meta",
            r#"<package><person userid="alice" role="maintainer"/></package>"#,
        ),
        ("/source/Visible/readonly/_meta", "<package/>"),
        (
            "/source/Hidden/_meta",
            "<project><access><disable/></access></project>",
        ),
        ("/source/Hidden/pkg/_meta", "<package/>"),
    ] {
        fixture.put_project_as_admin(path, document).await;
    }

    let pool = fixture.db.db().pool();
    sqlx::query(
        "INSERT INTO users (login) VALUES
         ('match_user-zulu'), ('match_user-bravo'), ('MATCH_user-alpha'), ('match-user-decoy')",
    )
    .execute(pool)
    .await
    .expect("seed role candidate users");
    sqlx::query(
        "INSERT INTO groups (title) VALUES
         ('match_group-zulu'), ('match_group-delta'), ('MATCH_group-charlie'), ('match-group-decoy')",
    )
    .execute(pool)
    .await
    .expect("seed role candidate groups");

    let bff = Api::new(
        &ui_session::config(),
        pool.clone(),
        None,
        backend::sources(&fixture.db),
    )
    .expect("assemble BFF on the fixture database")
    .router();
    let cookie = ui_session::cookie(pool, "alice").await;
    let browser_get = |uri: String| {
        bff.clone().oneshot(
            Request::get(uri)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("browser GET"),
        )
    };

    let client = fixture.tls.client(Some(fixture.tls.identity()));
    for (mode, audience) in [("rw", RW_AUDIENCE), ("ro", RO_AUDIENCE)] {
        let token = fixture.token(json!(audience));
        for (action, scopes) in [
            (
                "get_project_role_principals",
                [("Maintained", None), ("Visible", None), ("Hidden", None)],
            ),
            (
                "get_package_role_principals",
                [
                    ("Visible", Some("maintained")),
                    ("Visible", Some("readonly")),
                    ("Hidden", Some("pkg")),
                ],
            ),
        ] {
            for ((project, package), status) in scopes.into_iter().zip([
                StatusCode::OK,
                StatusCode::FORBIDDEN,
                StatusCode::NOT_FOUND,
            ]) {
                let mut browser = format!("/ui-api/v1/projects/{project}");
                let mut mcp = format!(
                    "/internal/mcp/v1/{mode}/read/obsr_meta_read/{action}?project={project}"
                );
                if let Some(package) = package {
                    browser.push_str(&format!("/packages/{package}"));
                    mcp.push_str(&format!("&package={package}"));
                }
                browser.push_str("/roles/principals");

                if status != StatusCode::OK {
                    let query = "kind=user&q=match%5F";
                    let bff_response = browser_get(format!("{browser}?{query}"))
                        .await
                        .expect("BFF permission response");
                    assert_eq!(bff_response.status(), status, "{browser}");
                    let route = format!("{mcp}&{query}");
                    let response = fixture.read(&client, &route, &token).await;
                    assert_eq!(response.status(), bff_response.status(), "{route}");
                    continue;
                }

                for (kind, items) in [
                    ("user", ["MATCH_user-alpha", "match_user-bravo"]),
                    ("group", ["MATCH_group-charlie", "match_group-delta"]),
                ] {
                    let query = format!("kind={kind}&q=MaTcH%5F&limit=2");
                    let response = browser_get(format!("{browser}?{query}"))
                        .await
                        .expect("BFF candidate response");
                    assert_eq!(response.status(), StatusCode::OK, "{browser}?{query}");
                    let body = to_bytes(response.into_body(), 4096)
                        .await
                        .expect("BFF response body");
                    let expected: Value = serde_json::from_slice(&body).expect("BFF candidates");
                    assert_eq!(expected, json!({"items": items}));

                    let route = format!("{mcp}&{query}");
                    let full =
                        read_role_principal_envelope(&fixture, &client, &route, &token).await;
                    assert_eq!(full["data"], expected, "{route}");
                    assert_eq!(full["truncated"], false, "{route}");

                    let paged = format!("{route}&page_limit=1");
                    let first =
                        read_role_principal_envelope(&fixture, &client, &paged, &token).await;
                    assert_eq!(first["data"], json!({"items": [&expected["items"][0]]}));
                    assert_eq!(first["truncated"], true, "{paged}");
                    let cursor = first["next_cursor"].as_str().expect("candidate cursor");
                    let next = format!("{paged}&cursor={cursor}");
                    let last = read_role_principal_envelope(&fixture, &client, &next, &token).await;
                    assert_eq!(last["data"], json!({"items": [&expected["items"][1]]}));
                    assert_eq!(last["truncated"], false, "{next}");
                    assert!(last.get("next_cursor").is_none(), "{next}");
                }

                for query in [
                    "q=match",
                    "kind=user",
                    "kind=person&q=match",
                    "kind=user&q=%20%20",
                    "kind=user&q=match&limit=0",
                    "kind=group&q=match&limit=21",
                ] {
                    let response = browser_get(format!("{browser}?{query}"))
                        .await
                        .expect("BFF invalid query response");
                    assert_eq!(
                        response.status(),
                        StatusCode::BAD_REQUEST,
                        "{browser}?{query}"
                    );
                    let route = format!("{mcp}&{query}");
                    let rejected = fixture.read(&client, &route, &token).await;
                    assert_eq!(rejected.status(), response.status(), "{route}");
                }
                let route = format!("{mcp}&kind=user&q=match&unknown=1");
                let rejected = fixture.read(&client, &route, &token).await;
                assert_eq!(rejected.status(), StatusCode::BAD_REQUEST, "{route}");
            }
        }
    }
}

async fn read_role_principal_envelope(
    fixture: &Fixture,
    client: &Client,
    route: &str,
    token: &str,
) -> Value {
    let response = fixture.read(client, route, token).await;
    assert_eq!(response.status(), StatusCode::OK, "{route}");
    response.json().await.expect("role principal envelope")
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
async fn rw_principal_during_jwks_outage() {
    assert_principal_during_jwks_outage(RW_PRINCIPAL, RW_AUDIENCE, RO_AUDIENCE).await;
}

#[tokio::test]
async fn ro_principal_during_jwks_outage() {
    assert_principal_during_jwks_outage(RO_PRINCIPAL, RO_AUDIENCE, RW_AUDIENCE).await;
}

async fn assert_principal_during_jwks_outage(route: &str, audience: &str, other_audience: &str) {
    let fixture = Fixture::start().await;
    // Advancing the JWKS cooldown also advances the listener's header timeout.
    let client = fixture
        .tls
        .client_builder(Some(fixture.tls.identity()))
        .pool_max_idle_per_host(0)
        .build()
        .expect("build HTTPS fixture client without idle connections");
    let claims = fixture.claims(json!(audience));
    let valid = sign(&fixture.key, &claims);
    let unknown = sign_with_kid(&fixture.key, "unpublished-fixture-key", &claims);
    let status = async |token: &str| fixture.read(&client, route, token).await.status();

    fixture.idp.jwks_available(false);
    assert_eq!(
        status(&valid).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "cold verifier has no JWKS"
    );

    fixture.idp.jwks_available(true);
    advance_jwks_backoff().await;
    assert_eq!(status(&valid).await, StatusCode::OK, "warm the verifier");
    fixture.idp.jwks_available(false);
    assert_eq!(
        status(&valid).await,
        StatusCode::OK,
        "a warm verifier can use a cached key"
    );
    fixture.suspend_alice().await;
    assert_eq!(
        status(&valid).await,
        StatusCode::FORBIDDEN,
        "account suspension applies immediately during the outage"
    );
    fixture.set_alice_suspension(Suspension::Lift).await;

    advance_jwks_backoff().await;
    assert_eq!(
        status(&unknown).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "an unknown kid requires a JWKS refresh that fails"
    );
    assert_eq!(
        status(&valid).await,
        StatusCode::OK,
        "the failed refresh does not discard cached keys"
    );
    let mut expired = claims.clone();
    expired["exp"] = json!(1);
    for (case, invalid) in [
        ("incorrect signature", sign(&signing_key(), &claims)),
        ("wrong audience", fixture.token(json!(other_audience))),
        ("expired token", sign(&fixture.key, &expired)),
    ] {
        assert_eq!(status(&invalid).await, StatusCode::UNAUTHORIZED, "{case}");
    }

    fixture.idp.jwks_available(true);
    advance_jwks_backoff().await;
    assert_eq!(
        status(&unknown).await,
        StatusCode::UNAUTHORIZED,
        "the recovered JWKS still does not contain the unknown key"
    );
    assert_eq!(status(&valid).await, StatusCode::OK, "recovered verifier");
}

async fn advance_jwks_backoff() {
    // Advance the verifier's 30-second cooldown without pausing during HTTP or DB I/O.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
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
