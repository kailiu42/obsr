#[path = "support/build_control.rs"]
pub mod build_control;
#[path = "support/source.rs"]
pub mod support;

use std::{fmt::Write as _, future::Future, pin::pin, sync::Arc, time::Duration};

use aws_lc_rs::hmac::{self, HMAC_SHA256, Key};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use build_control::{Call, FakeBuildControl};
use futures_util::future::BoxFuture;
use obsr_api::{Api, BuildCommands};
use obsr_backend::{
    BackendError, BuildControlAction, BuildControlPlan, BuildControlQuery, ControlExecution,
    testing::{TestLayerCommit, TestLayerFile},
};
use obsr_db::{
    advisory,
    auth::{
        trigger_tokens::{PgTriggerTokens, TokenChange, TriggerTokenRepository},
        users::{PgUsers, Suspension, UserRepository},
    },
    source::{
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
        scm::{self, queue::PgScmQueue},
    },
};
use obsr_model::types::{Arch, MultibuildName, Prp, SysrqKey};
use roxmltree::Document;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, PgTransaction};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, TriggerRing};
use time::OffsetDateTime;
use tokio::{sync::Notify, time::timeout};

const OLD: (&str, [u8; 32]) = ("old", [0x71; 32]);
const NEW: (&str, [u8; 32]) = ("new", [0x72; 32]);
const ORIGINAL_RING: TriggerRing<'static> = TriggerRing {
    active: OLD.0,
    keys: &[OLD],
};
const ALICE_TOKENS: &str = "/person/alice/token";
const REBUILD: &str = "?operation=rebuild";
const BOUND: &str = "?operation=rebuild&project=Example&package=pkg";
const BOUND_SERVICE: &str = "?operation=runservice&project=Example&package=pkg";
const SYNC: &str = "?operation=scmsync";
const BOUND_SYNC: &str = "?operation=scmsync&project=Sync";
const BOUND_PACKAGE_SYNC: &str = "?operation=scmsync&project=Example&package=pkg";
const SCM_TRIGGER: &str = "/trigger/scmsync";
const GIT_URL: &str = "https://git.example.test/source.git";
const SERVICE_TRIGGER: &str = "/trigger/runservice";
const WEBHOOK: &str = "/trigger/webhook";
const SIGNATURE: &str = "x-obs-signature";
const HUB: &str = "x-hub-signature-256";
const PAGURE: &str = "x-pagure-signature-256";
const GITLAB: &str = "x-gitlab-token";
const AUTHORIZATION: &str = "authorization";
const MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const REPOSITORIES: &str = "\
    <repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository>\
    <repository name=\"extra\"><arch>x86_64</arch></repository>";
const SERVICE_PLAN: &str = "<services><service name=\"verify_file\">\
    <param name=\"file\">payload</param><param name=\"verifier\">sha256</param>\
    <param name=\"checksum\">6607925962df139fddf9711efc3ec5299f9fb9c09db98c928bf8ed3b0da7385c</param>\
    </service></services>";
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    source: SourceApi,
    router: Router,
    control: Arc<FakeBuildControl>,
}

impl Fixture {
    async fn start() -> Self {
        let source = SourceApi::start().await;
        let config = source.trigger_config(Some(ORIGINAL_RING));
        let control = Arc::new(FakeBuildControl::default());
        let router = source
            .replica(&config)
            .with_build_control(control.clone())
            .router();
        let fixture = Self {
            source,
            router,
            control,
        };
        for bearer in [ALICE, BOB] {
            SourceApi::call_on(&fixture.router, Method::GET, "/source", Some(bearer), "")
                .await
                .assert_status(StatusCode::OK);
        }
        fixture.put_project(MAINTAINER).await;
        fixture.put_package().await;
        fixture
    }

    fn replica(&self, keys: &[(&str, [u8; 32])]) -> Api {
        let config = self.source.trigger_config(Some(TriggerRing {
            active: NEW.0,
            keys,
        }));
        self.source
            .replica(&config)
            .with_build_control(self.control.clone())
    }

    fn pool(&self) -> &PgPool {
        self.source.db().pool()
    }

    async fn put_project(&self, options: &str) {
        SourceApi::call_on(
            &self.router,
            Method::PUT,
            "/source/Example/_meta",
            Some(ADMIN),
            format!("<project>{options}{REPOSITORIES}</project>"),
        )
        .await
        .assert_ok();
    }

    async fn put_package(&self) {
        SourceApi::call_on(
            &self.router,
            Method::PUT,
            "/source/Example/pkg/_meta",
            Some(ADMIN),
            "<package/>",
        )
        .await
        .assert_ok();
    }

    async fn create_sync_project(&self) {
        SourceApi::call_on(
            &self.router,
            Method::PUT,
            "/source/Sync/_meta",
            Some(ADMIN),
            "<project/>",
        )
        .await
        .assert_ok();
        SourceApi::call_on(
            &self.router,
            Method::POST,
            "/source/Sync/_yocto?cmd=setrole&role=bitbake",
            Some(ADMIN),
            "",
        )
        .await
        .assert_ok();
        self.put_sync_project(MAINTAINER).await;
    }

    async fn put_sync_project(&self, options: &str) {
        SourceApi::call_on(
            &self.router,
            Method::PUT,
            "/source/Sync/_meta",
            Some(ADMIN),
            format!("<project>{options}<scmsync>{GIT_URL}</scmsync></project>"),
        )
        .await
        .assert_ok();
    }

    async fn put_service(&self) {
        for (path, content) in [
            ("/source/Example/pkg/payload", "token-service\n"),
            ("/source/Example/pkg/_service", SERVICE_PLAN),
        ] {
            SourceApi::call_on(&self.router, Method::PUT, path, Some(ADMIN), content)
                .await
                .assert_status(StatusCode::OK);
        }
    }

    async fn issue(&self, query: &str) -> Issued {
        issue(&self.router, ALICE, ALICE_TOKENS, query).await
    }

    async fn metadata(&self, token: &Issued) -> (i64, Option<i64>, Option<OffsetDateTime>) {
        sqlx::query_as("SELECT owner_id, package_id, triggered_at FROM trigger_tokens WHERE id=$1")
            .bind(token.id)
            .fetch_one(self.pool())
            .await
            .expect("read persisted trigger metadata")
    }

    async fn audit(&self, token: &Issued) -> Vec<Invocation> {
        sqlx::query_as(
            "SELECT project_id, package_id, started_at, finished_at, result, message_digest
             FROM trigger_invocations WHERE token_id=$1 ORDER BY id",
        )
        .bind(token.id)
        .fetch_all(self.pool())
        .await
        .expect("read trigger invocation audit")
    }

    async fn revisions(&self, package_id: i64) -> Vec<ServiceRevision> {
        sqlx::query_as(
            "SELECT rev, user_login, comment, actor, mark, task_id
             FROM source_revisions AS revision
             LEFT JOIN source_service_runs AS run ON run.revision_id=revision.id
             WHERE revision.package_id=$1 ORDER BY rev",
        )
        .bind(package_id)
        .fetch_all(self.pool())
        .await
        .expect("read persisted revisions, service runs, and their queue entries")
    }

    async fn assert_unused(&self, token: &Issued) {
        assert_eq!(
            self.metadata(token).await.2,
            None,
            "rejection recorded activity"
        );
        assert!(
            self.audit(token).await.is_empty(),
            "rejection recorded admission"
        );
        assert!(
            self.control.take_calls().is_empty(),
            "rejection dispatched a build"
        );
    }

    async fn close(self) {
        drop((self.router, self.control));
        self.source.close().await;
    }
}

#[derive(sqlx::FromRow, Debug, PartialEq, Eq)]
struct Invocation {
    project_id: Option<i64>,
    package_id: Option<i64>,
    started_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
    result: String,
    message_digest: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow, Debug, PartialEq, Eq)]
struct ServiceRevision {
    rev: i64,
    user_login: String,
    comment: Option<String>,
    actor: Option<String>,
    mark: Option<String>,
    task_id: Option<i64>,
}

impl ServiceRevision {
    fn assert_rerun(&self, rev: i64) {
        assert_eq!(self.rev, rev);
        assert_eq!(self.user_login, "alice");
        assert_eq!(self.actor.as_deref(), Some("alice"));
        assert_eq!(self.comment, None, "credentials must not enter history");
        assert!(self.mark.is_some(), "rerun has no service mark");
        assert!(self.task_id.is_some(), "rerun did not queue a service task");
    }
}

struct Issued {
    id: i64,
    value: String,
}

impl Issued {
    fn authorization(&self) -> String {
        format!("Token {}", self.value)
    }

    fn signature(&self, body: &[u8]) -> String {
        let tag = hmac::sign(&Key::new(HMAC_SHA256, self.value.as_bytes()), body);
        let mut signature = String::with_capacity("sha256=".len() + 64);
        signature.push_str("sha256=");
        for byte in tag.as_ref() {
            write!(signature, "{byte:02x}").expect("write fixture signature");
        }
        signature
    }

    async fn trigger(&self, router: &Router, path: &str) -> TestResponse {
        let response = invoke(router, path, &[(AUTHORIZATION, &self.authorization())], &[]).await;
        assert_redacted(&response, &self.value);
        response
    }

    async fn signed(&self, router: &Router, path: &str, name: &str, body: &[u8]) -> TestResponse {
        let signature = self.signature(body);
        let path = format!("{path}?id={}", self.id);
        let response = invoke(router, &path, &[(name, &signature)], body).await;
        assert_redacted(&response, &signature);
        assert_redacted(&response, &self.value);
        response
    }
}

async fn manage(
    router: &Router,
    method: Method,
    path: &str,
    bearer: &str,
    body: impl Into<Body>,
) -> TestResponse {
    SourceApi::send_to(
        router,
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::CONTENT_TYPE, "application/xml")
            .body(body.into())
            .expect("build management request"),
    )
    .await
}

async fn issue(router: &Router, bearer: &str, path: &str, query: &str) -> Issued {
    let (id, value) = manage(router, Method::POST, &format!("{path}{query}"), bearer, "")
        .await
        .issued_trigger_token();
    Issued { id, value }
}

async fn invoke(
    router: &Router,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TestResponse {
    let mut req = Request::post(path);
    for &(name, value) in headers {
        req = req.header(name, value);
    }
    SourceApi::send_to(
        router,
        req.body(Body::from(body.to_vec()))
            .expect("trigger request"),
    )
    .await
}

fn assert_redacted(response: &TestResponse, secret: &str) {
    assert!(
        !response.text().contains(secret)
            && response
                .headers
                .values()
                .all(|value| !value.to_str().is_ok_and(|value| value.contains(secret))),
        "response disclosed a credential"
    );
}

fn token_list<'a>(response: &'a TestResponse, secret: &Issued) -> Document<'a> {
    assert_redacted(response, &secret.value);
    response.assert_api_wire_xml(StatusCode::OK);
    let doc = Document::parse(response.text()).expect("valid token directory");
    assert!(doc.root_element().has_tag_name("directory"));
    doc
}

fn trigger_error(response: &TestResponse, status: StatusCode, code: &str) {
    response.assert_error(status, code);
    assert!(!response.headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn osc_create_command_is_optional_but_must_be_unique_and_exact() {
    let f = Fixture::start().await;
    let default = f.issue("?cmd=create").await;
    let bound = f
        .issue("?cmd=create&operation=rebuild&project=Example&package=pkg")
        .await;
    for query in [
        "cmd=",
        "cmd=delete",
        "cmd=create&cmd=create",
        "cmd=create&extra=1",
    ] {
        let response = manage(
            &f.router,
            Method::POST,
            &format!("{ALICE_TOKENS}?{query}"),
            ALICE,
            "",
        )
        .await;
        response.assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    }

    let response = manage(&f.router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    assert_redacted(&response, &bound.value);
    let list = token_list(&response, &default);
    let root = list.root_element();
    assert_eq!(root.attribute("count"), Some("2"));
    let mut entries = root.children().filter(|node| node.has_tag_name("entry"));
    let service = entries.next().expect("default token");
    assert_eq!(
        service.attribute("id"),
        Some(default.id.to_string().as_str())
    );
    assert_eq!(service.attribute("kind"), Some("runservice"));
    let rebuild = entries.next().expect("bound token");
    assert_eq!(rebuild.attribute("id"), Some(bound.id.to_string().as_str()));
    assert_eq!(rebuild.attribute("kind"), Some("rebuild"));
    assert_eq!(rebuild.attribute("project"), Some("Example"));
    assert_eq!(rebuild.attribute("package"), Some("pkg"));
    assert!(entries.next().is_none());
    f.close().await;
}

#[tokio::test]
async fn scmsync_lists_mixed_bindings_and_admits_project_checks() {
    let f = Fixture::start().await;
    f.create_sync_project().await;
    for query in [
        "?operation=scmsync&package=pkg",
        "?operation=rebuild&project=Sync",
    ] {
        manage(
            &f.router,
            Method::POST,
            &format!("{ALICE_TOKENS}{query}"),
            ALICE,
            "",
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    }

    let global = f.issue(SYNC).await;
    let package = f.issue(BOUND).await;
    let bound = f.issue(BOUND_SYNC).await;
    let package_sync = f.issue(BOUND_PACKAGE_SYNC).await;
    let response = manage(&f.router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    let list = token_list(&response, &bound);
    assert_eq!(list.root_element().attribute("count"), Some("4"));
    for (token, operation, project, package_name) in [
        (&global, "scmsync", None, None),
        (&package, "rebuild", Some("Example"), Some("pkg")),
        (&bound, "scmsync", Some("Sync"), None),
        (&package_sync, "scmsync", Some("Example"), Some("pkg")),
    ] {
        assert_redacted(&response, &token.value);
        let id = token.id.to_string();
        let entry = list
            .root_element()
            .children()
            .find(|entry| entry.attribute("id") == Some(id.as_str()))
            .expect("issued token is listed");
        assert_eq!(entry.attribute("kind"), Some(operation));
        assert_eq!(entry.attribute("project"), project);
        assert_eq!(entry.attribute("package"), package_name);
    }

    for (token, path, status, code) in [
        (
            &global,
            SCM_TRIGGER,
            StatusCode::BAD_REQUEST,
            "missing_parameter",
        ),
        (
            &bound,
            "/trigger?project=Example",
            StatusCode::FORBIDDEN,
            "invalid_token",
        ),
        (
            &bound,
            "/trigger?package=pkg",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &bound,
            "/trigger?repository=standard",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &bound,
            "/trigger?arch=x86_64",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &bound,
            "/trigger/rebuild",
            StatusCode::FORBIDDEN,
            "invalid_token",
        ),
    ] {
        trigger_error(&token.trigger(&f.router, path).await, status, code);
    }
    let body = b"not an event document; only authentication uses the body";
    trigger_error(
        &global.signed(&f.router, WEBHOOK, SIGNATURE, body).await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    let response = invoke(
        &f.router,
        &format!("{WEBHOOK}?id={}&project=Sync", bound.id),
        &[(SIGNATURE, &bound.signature(body))],
        body,
    )
    .await;
    trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");
    f.assert_unused(&global).await;
    f.assert_unused(&bound).await;

    // Hold a worker claim without running a fetch. Requests while it is in
    // flight must request one follow-up, not replace or finish its lease.
    let claim = PgScmQueue::new(f.source.db())
        .claim(1, Duration::from_secs(60), "trigger-test")
        .await
        .expect("claim initial SCM check")
        .pop()
        .expect("metadata queued a project SCM check");
    let project_id = claim.item.project_id;
    bound.trigger(&f.router, "/trigger").await.assert_ok();
    bound
        .signed(&f.router, WEBHOOK, SIGNATURE, body)
        .await
        .assert_ok();
    trigger_error(
        &bound.signed(&f.router, SCM_TRIGGER, HUB, body).await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );
    global
        .trigger(&f.router, "/trigger/scmsync?project=Sync")
        .await
        .assert_ok();
    let audit = f.audit(&bound).await;
    let unbound_audit = f.audit(&global).await;
    assert_eq!(audit.len(), 2, "replays must not be admitted");
    assert_eq!(unbound_audit.len(), 1);
    assert_eq!(audit[0].message_digest, None);
    let digest: [u8; 32] = Sha256::digest(body).into();
    assert_eq!(audit[1].message_digest.as_deref(), Some(&digest[..]));
    for call in audit.into_iter().chain(unbound_audit) {
        assert_eq!(call.project_id, Some(project_id));
        assert_eq!(call.package_id, None);
        assert_eq!(call.result, "succeeded");
        assert!(call.finished_at.is_some());
    }

    let mut tx = f.pool().begin().await.expect("begin finishing claim");
    PgProjects
        .lock(&mut tx, project_id)
        .await
        .expect("lock project before finishing claim");
    let commit = "0123456789abcdef0123456789abcdef01234567"
        .parse()
        .expect("fixture commit");
    scm::queue::finish(&mut tx, &claim, &commit)
        .await
        .expect("finish the original check");
    tx.commit().await.expect("commit completed check");
    let pending = sqlx::query_as::<_, (String, bool, Option<OffsetDateTime>)>(
        "SELECT state, rerun, run_at FROM scm_sources WHERE id = $1",
    )
    .bind(claim.id)
    .fetch_one(f.pool())
    .await
    .expect("read next scheduled SCM check");
    assert_eq!(pending.0, "pending");
    assert!(!pending.1);
    assert!(pending.2.is_some());
    f.close().await;
}

#[tokio::test]
async fn scmsync_rechecks_owner_and_cannot_redirect_a_recreated_project_binding() {
    let f = Fixture::start().await;
    f.create_sync_project().await;
    let token = f.issue(BOUND_SYNC).await;
    let claim = PgScmQueue::new(f.source.db())
        .claim(1, Duration::from_secs(60), "trigger-test")
        .await
        .expect("claim initial SCM check")
        .pop()
        .expect("metadata queued a project SCM check");
    let body = b"pull latest source";
    for (options, status, code) in [
        ("", StatusCode::FORBIDDEN, "permission_denied"),
        (
            "<access><disable/></access>",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            r#"<person userid="alice" role="maintainer"/><lock><enable/></lock>"#,
            StatusCode::FORBIDDEN,
            "locked",
        ),
    ] {
        f.put_sync_project(options).await;
        trigger_error(
            &token.signed(&f.router, WEBHOOK, SIGNATURE, body).await,
            status,
            code,
        );
        if status == StatusCode::NOT_FOUND {
            assert_hidden_sync_binding(&f.router, &token).await;
        }
    }
    let rerun: bool = sqlx::query_scalar("SELECT rerun FROM scm_sources WHERE id = $1")
        .bind(claim.id)
        .fetch_one(f.pool())
        .await
        .expect("read rerun flag for running check");
    assert!(
        !rerun,
        "unauthorized requests must not queue follow-up work"
    );

    SourceApi::call_on(
        &f.router,
        Method::POST,
        "/source/Sync?cmd=unlock&comment=replace",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    SourceApi::call_on(&f.router, Method::DELETE, "/source/Sync", Some(ADMIN), "")
        .await
        .assert_ok();
    f.create_sync_project().await;
    assert_hidden_sync_binding(&f.router, &token).await;
    trigger_error(
        &token
            .trigger(&f.router, "/trigger/scmsync?project=Sync")
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    f.assert_unused(&token).await;
    f.close().await;
}

async fn assert_hidden_sync_binding(router: &Router, token: &Issued) {
    let response = manage(router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    let list = token_list(&response, token);
    let entry = list
        .root_element()
        .first_element_child()
        .expect("retained token");
    assert_eq!(entry.attribute("id"), Some(token.id.to_string().as_str()));
    assert_eq!(entry.attribute("project"), None);
    assert_eq!(entry.attribute("package"), None);
}

#[tokio::test]
async fn package_scmsync_requires_an_exact_source_and_rechecks_the_package_owner() {
    let f = Fixture::start().await;
    let token = f.issue(BOUND_PACKAGE_SYNC).await;
    let unbound = f.issue(SYNC).await;
    let package_id = f.metadata(&token).await.1.expect("bound package");
    let project_id: i64 = sqlx::query_scalar("SELECT project_id FROM packages WHERE id = $1")
        .bind(package_id)
        .fetch_one(f.pool())
        .await
        .expect("resolve package's project");
    let body = b"refresh this package";
    let exact_selector = "/trigger/scmsync?project=Example&package=pkg";

    f.put_project("").await;
    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::FORBIDDEN,
        "permission_denied",
    );
    SourceApi::call_on(
        &f.router,
        Method::PUT,
        "/source/Example/pkg/_meta",
        Some(ADMIN),
        format!("<package>{MAINTAINER}<lock><enable/></lock></package>"),
    )
    .await
    .assert_ok();
    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::FORBIDDEN,
        "locked",
    );
    SourceApi::call_on(
        &f.router,
        Method::POST,
        "/source/Example/pkg?cmd=unlock&comment=sync",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    f.put_project(MAINTAINER).await;

    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::BAD_REQUEST,
        "no_scm_source",
    );
    let queue = PgScmQueue::new(f.source.db());
    let url = GIT_URL.parse().expect("valid fixture SCM URL");
    let mut tx = f.pool().begin().await.expect("begin project registration");
    let project_source = scm::set_source(&mut tx, project_id, None, &url)
        .await
        .expect("register project-wide source");
    tx.commit().await.expect("commit project registration");
    let claims = queue
        .claim(1, Duration::from_secs(60), "trigger-test")
        .await
        .expect("claim project check");
    assert_eq!(claims[0].id, project_source);
    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::BAD_REQUEST,
        "no_scm_source",
    );
    f.assert_unused(&token).await;

    let mut tx = f.pool().begin().await.expect("begin package registration");
    let package_source = scm::set_source(&mut tx, project_id, Some(package_id), &url)
        .await
        .expect("register exact package source");
    tx.commit().await.expect("commit package registration");
    let claims = queue
        .claim(1, Duration::from_secs(60), "trigger-test")
        .await
        .expect("claim package check");
    assert_eq!(claims[0].id, package_source);
    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::BAD_REQUEST,
        "no_scm_source",
    );
    let reruns: Vec<bool> =
        sqlx::query_scalar("SELECT rerun FROM scm_sources WHERE id IN ($1, $2) ORDER BY id")
            .bind(project_source)
            .bind(package_source)
            .fetch_all(f.pool())
            .await
            .expect("read inherited project and package follow-up state");
    assert_eq!(
        reruns,
        [false, false],
        "project-owned sources must not rerun"
    );

    let mut tx = f
        .pool()
        .begin()
        .await
        .expect("begin removing project source");
    assert!(
        scm::remove_source(&mut tx, project_id, None)
            .await
            .expect("remove the project SCM registration")
    );
    tx.commit().await.expect("commit removal");

    f.put_project("").await;
    trigger_error(
        &token.signed(&f.router, SCM_TRIGGER, SIGNATURE, body).await,
        StatusCode::FORBIDDEN,
        "permission_denied",
    );
    trigger_error(
        &token.trigger(&f.router, exact_selector).await,
        StatusCode::FORBIDDEN,
        "permission_denied",
    );
    f.assert_unused(&token).await;
    let rerun: bool = sqlx::query_scalar("SELECT rerun FROM scm_sources WHERE id = $1")
        .bind(package_source)
        .fetch_one(f.pool())
        .await
        .expect("read package follow-up state after permission revocation");
    assert!(!rerun, "denied triggers must not queue a package rerun");
    f.put_project(MAINTAINER).await;

    trigger_error(
        &token
            .trigger(&f.router, "/trigger/scmsync?project=Example&package=other")
            .await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    let signed_selector = format!("{exact_selector}&id={}", token.id);
    trigger_error(
        &invoke(
            &f.router,
            &signed_selector,
            &[(SIGNATURE, &token.signature(body))],
            body,
        )
        .await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    trigger_error(
        &unbound
            .signed(&f.router, SCM_TRIGGER, SIGNATURE, body)
            .await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    f.assert_unused(&token).await;
    f.assert_unused(&unbound).await;

    token
        .signed(&f.router, SCM_TRIGGER, SIGNATURE, body)
        .await
        .assert_ok();
    trigger_error(
        &token.signed(&f.router, WEBHOOK, HUB, body).await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );
    token.trigger(&f.router, exact_selector).await.assert_ok();
    unbound.trigger(&f.router, exact_selector).await.assert_ok();
    let audit = f.audit(&token).await;
    let unbound_audit = f.audit(&unbound).await;
    assert_eq!(audit.len(), 2);
    assert_eq!(unbound_audit.len(), 1);
    let digest: [u8; 32] = Sha256::digest(body).into();
    assert_eq!(audit[0].message_digest.as_deref(), Some(&digest[..]));
    assert_eq!(audit[1].message_digest, None);
    for call in audit.into_iter().chain(unbound_audit) {
        assert_eq!(call.project_id, None);
        assert_eq!(call.package_id, Some(package_id));
        assert_eq!(call.result, "succeeded");
        assert!(call.finished_at.is_some());
    }

    let rerun: bool = sqlx::query_scalar("SELECT rerun FROM scm_sources WHERE id = $1")
        .bind(package_source)
        .fetch_one(f.pool())
        .await
        .expect("read package follow-up state");
    assert!(rerun, "an independent package registration should rerun");
    f.close().await;
}

#[tokio::test]
async fn package_scmsync_does_not_satisfy_project_tokens_and_blocks_source_writes() {
    let f = Fixture::start().await;
    SourceApi::call_on(
        &f.router,
        Method::PUT,
        "/source/Example/pkg/payload",
        Some(ADMIN),
        "release source\n",
    )
    .await
    .assert_status(StatusCode::OK);
    let sync = f.issue("?operation=scmsync&project=Example").await;
    let service = f.issue(BOUND_SERVICE).await;
    let release = f
        .issue("?operation=release&project=Example&package=pkg")
        .await;
    let package_id = f.metadata(&service).await.1.expect("bound package");
    let project_id: i64 = sqlx::query_scalar("SELECT project_id FROM packages WHERE id = $1")
        .bind(package_id)
        .fetch_one(f.pool())
        .await
        .expect("resolve package's project");
    let mut tx = f.pool().begin().await.expect("begin fixture registration");
    let url = GIT_URL.parse().expect("valid fixture SCM URL");
    scm::set_source(&mut tx, project_id, Some(package_id), &url)
        .await
        .expect("register a legacy package source");
    tx.commit().await.expect("commit registration");
    trigger_error(
        &sync.trigger(&f.router, SCM_TRIGGER).await,
        StatusCode::BAD_REQUEST,
        "no_scm_source",
    );
    let revisions = f.revisions(package_id).await;
    trigger_error(
        &service.trigger(&f.router, SERVICE_TRIGGER).await,
        StatusCode::FORBIDDEN,
        "scmsync_read_only",
    );
    trigger_error(
        &release.trigger(&f.router, "/trigger/release").await,
        StatusCode::NOT_FOUND,
        "no_release_target_found",
    );
    for token in [&sync, &service, &release] {
        f.assert_unused(token).await;
    }
    assert_eq!(f.revisions(package_id).await, revisions);
    f.close().await;
}

#[tokio::test]
async fn release_rejects_layer_package_sources_before_admission() {
    let f = Fixture::start().await;
    SourceApi::call_on(
        &f.router,
        Method::PUT,
        "/source/Layer/_meta",
        Some(ADMIN),
        format!("<project>{MAINTAINER}</project>"),
    )
    .await
    .assert_ok();
    SourceApi::call_on(
        &f.router,
        Method::POST,
        "/source/Layer/_yocto?cmd=setrole&role=layer",
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();
    SourceApi::call_on(
        &f.router,
        Method::PUT,
        "/source/Layer/_meta",
        Some(ALICE),
        format!(
            "<project>{MAINTAINER}<repository name=\"layer\"/>\
             <scmsync>{GIT_URL}?subdir=meta</scmsync></project>"
        ),
    )
    .await
    .assert_ok();
    f.source
        .store()
        .publish_layer(
            &"Layer".parse().expect("project name"),
            &[
                TestLayerFile {
                    path: "meta/conf/layer.conf",
                    content: b"BBFILE_COLLECTIONS += 'example'\n",
                    executable: false,
                },
                TestLayerFile {
                    path: "meta/recipes-example/example/example_1.bb",
                    content: b"SUMMARY = \"Example recipe\"\n",
                    executable: false,
                },
            ],
            TestLayerCommit {
                author: "Fixture <fixture@example.invalid>",
                authored_at: OffsetDateTime::UNIX_EPOCH,
                message: "Initial layer snapshot",
            },
        )
        .await;
    let release = f
        .issue("?operation=release&project=Layer&package=example")
        .await;
    trigger_error(
        &release.trigger(&f.router, "/trigger/release").await,
        StatusCode::BAD_REQUEST,
        "unsupported",
    );
    f.assert_unused(&release).await;
    f.close().await;
}

#[tokio::test]
async fn management_is_owner_scoped_and_plaintext_is_returned_only_on_issue() {
    let f = Fixture::start().await;
    let router = &f.router;
    let token = f
        .issue(&format!("{BOUND}&description=nightly%20%26%20manual"))
        .await;
    let item = format!("{ALICE_TOKENS}/{}", token.id);
    let bob_tokens = "/person/bob/token";
    let bob_item = format!("{bob_tokens}/{}", token.id);

    for (method, path, body) in [
        (Method::GET, ALICE_TOKENS, ""),
        (Method::POST, ALICE_TOKENS, ""),
        (Method::PUT, item.as_str(), r#"<token enabled="false"/>"#),
        (Method::DELETE, item.as_str(), ""),
    ] {
        let response = manage(router, method, path, BOB, body).await;
        assert_redacted(&response, &token.value);
        response.assert_error(StatusCode::FORBIDDEN, "change_userinfo_no_permission");
    }
    for (method, body) in [
        (Method::PUT, r#"<token enabled="false"/>"#),
        (Method::DELETE, ""),
    ] {
        let response = manage(router, method, &bob_item, ADMIN, body).await;
        assert_redacted(&response, &token.value);
        response.assert_error(StatusCode::FORBIDDEN, "invalid_token");
    }
    let bob = issue(router, ADMIN, bob_tokens, "").await;
    let response = manage(router, Method::GET, bob_tokens, BOB, "").await;
    assert_redacted(&response, &token.value);
    let list = token_list(&response, &bob);
    let root = list.root_element();
    assert_eq!(root.attribute("count"), Some("1"));
    let entry = root.first_element_child().expect("Bob's token");
    assert_eq!(entry.attribute("id"), Some(bob.id.to_string().as_str()));
    assert_eq!(entry.attribute("kind"), Some("runservice"));
    assert_eq!(entry.attribute("project"), None);
    assert_eq!(entry.attribute("package"), None);

    let response = manage(router, Method::GET, ALICE_TOKENS, ADMIN, "").await;
    let list = token_list(&response, &token);
    let root = list.root_element();
    assert_eq!(root.attribute("count"), Some("1"));
    let entry = root.first_element_child().expect("bound token entry");
    assert!(entry.has_tag_name("entry"));
    assert_eq!(entry.attribute("id"), Some(token.id.to_string().as_str()));
    assert_eq!(entry.attribute("string"), Some("********"));
    assert_eq!(entry.attribute("kind"), Some("rebuild"));
    assert_eq!(entry.attribute("project"), Some("Example"));
    assert_eq!(entry.attribute("package"), Some("pkg"));
    assert_eq!(entry.attribute("description"), Some("nightly & manual"));
    assert_eq!(entry.attribute("enabled"), Some("true"));
    assert_eq!(entry.attribute("triggered_at"), Some(""));

    for query in [
        "?operation=restartbuild",
        "?project=Example",
        "?package=pkg",
        "?operation=rebuild&operation=release",
    ] {
        manage(
            router,
            Method::POST,
            &format!("{ALICE_TOKENS}{query}"),
            ALICE,
            "",
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    }
    let response = manage(
        router,
        Method::PUT,
        &item,
        ALICE,
        r#"<token kind="release"/>"#,
    )
    .await;
    response.assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    let response = manage(
        router,
        Method::PUT,
        &item,
        ADMIN,
        r#"<token enabled="false" description="paused &amp; reviewed"/>"#,
    )
    .await;
    assert_redacted(&response, &token.value);
    response.assert_ok();
    let response = manage(router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    let list = token_list(&response, &token);
    let entry = list
        .root_element()
        .first_element_child()
        .expect("disabled token entry");
    assert_eq!(entry.attribute("enabled"), Some("false"));
    assert_eq!(entry.attribute("description"), Some("paused & reviewed"));
    trigger_error(
        &token.trigger(router, "/trigger").await,
        StatusCode::FORBIDDEN,
        "not_enabled_token",
    );

    manage(router, Method::DELETE, &item, ALICE, "")
        .await
        .assert_ok();
    let response = manage(router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    let list = token_list(&response, &token);
    assert_eq!(list.root_element().attribute("count"), Some("0"));
    assert!(list.root_element().first_element_child().is_none());
    trigger_error(
        &token.trigger(router, "/trigger").await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    let retained_seal: bool = sqlx::query_scalar(
        "SELECT ciphertext IS NOT NULL OR nonce IS NOT NULL OR key_id IS NOT NULL
         FROM trigger_tokens WHERE id=$1",
    )
    .bind(token.id)
    .fetch_one(f.pool())
    .await
    .expect("read revoked seal presence");
    assert!(!retained_seal, "revocation must erase sealed material");
    manage(
        router,
        Method::PUT,
        &item,
        ALICE,
        r#"<token enabled="true"/>"#,
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "invalid_token");
    f.assert_unused(&token).await;
    f.close().await;
}

#[tokio::test]
async fn rejects_ambiguous_credentials_and_wrong_operations_without_admission() {
    let f = Fixture::start().await;
    let router = &f.router;
    let token = f.issue(BOUND).await;
    let unbound = f.issue(REBUILD).await;
    let signature = token.signature(b"data");
    let auth = token.authorization();
    let wrong_token = "a".repeat(token.value.len());
    let signed = format!("{WEBHOOK}?id={}", token.id);
    let selector = format!("{signed}&project=Example");
    let bad_id = format!("{WEBHOOK}?id=0");
    let repeated_id = format!("{signed}&id={}", token.id);
    for (path, headers) in [
        ("/trigger", &[][..]),
        ("/trigger", &[(AUTHORIZATION, "Bearer source-alice")][..]),
        (
            "/trigger",
            &[
                (AUTHORIZATION, auth.as_str()),
                (GITLAB, token.value.as_str()),
            ][..],
        ),
        (
            "/trigger",
            &[
                (AUTHORIZATION, auth.as_str()),
                (AUTHORIZATION, auth.as_str()),
            ][..],
        ),
        (
            "/trigger",
            &[
                (GITLAB, token.value.as_str()),
                (GITLAB, token.value.as_str()),
            ][..],
        ),
        (WEBHOOK, &[(SIGNATURE, signature.as_str())][..]),
        (
            signed.as_str(),
            &[
                (SIGNATURE, signature.as_str()),
                (SIGNATURE, signature.as_str()),
            ][..],
        ),
        (
            signed.as_str(),
            &[(SIGNATURE, signature.as_str()), (HUB, signature.as_str())][..],
        ),
        (
            signed.as_str(),
            &[
                (SIGNATURE, signature.as_str()),
                (GITLAB, token.value.as_str()),
            ][..],
        ),
        (signed.as_str(), &[(AUTHORIZATION, auth.as_str())][..]),
        (signed.as_str(), &[(SIGNATURE, "sha1=aa")][..]),
        (bad_id.as_str(), &[(SIGNATURE, signature.as_str())][..]),
        (repeated_id.as_str(), &[(SIGNATURE, signature.as_str())][..]),
    ] {
        let response = invoke(router, path, headers, b"data").await;
        assert_redacted(&response, &token.value);
        assert_redacted(&response, &signature);
        trigger_error(&response, StatusCode::BAD_REQUEST, "invalid_parameter");
    }
    for (path, headers, data) in [
        (
            signed.as_str(),
            &[(SIGNATURE, signature.as_str())][..],
            &b"data\n"[..],
        ),
        (
            selector.as_str(),
            &[(SIGNATURE, signature.as_str())][..],
            &b"data"[..],
        ),
        (
            "/trigger/release",
            &[(AUTHORIZATION, auth.as_str())][..],
            &b""[..],
        ),
        ("/trigger", &[(GITLAB, wrong_token.as_str())][..], &b""[..]),
    ] {
        let response = invoke(router, path, headers, data).await;
        assert_redacted(&response, &signature);
        assert_redacted(&response, &token.value);
        trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");
    }
    trigger_error(
        &unbound.signed(router, WEBHOOK, SIGNATURE, b"data").await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    let response = SourceApi::send_to(
        router,
        Request::get(ALICE_TOKENS)
            .header(header::AUTHORIZATION, &auth)
            .body(Body::empty())
            .expect("authenticated route request"),
    )
    .await;
    assert_redacted(&response, &token.value);
    response.assert_status(StatusCode::UNAUTHORIZED);
    assert!(
        response.headers[header::WWW_AUTHENTICATE]
            .as_bytes()
            .starts_with(b"Bearer ")
    );
    SourceApi::call_on(router, Method::GET, "/trigger/rebuild", None, "")
        .await
        .assert_status(StatusCode::METHOD_NOT_ALLOWED);

    f.assert_unused(&token).await;
    f.assert_unused(&unbound).await;
    f.close().await;
}

#[tokio::test]
async fn rejects_release_selectors_for_signed_or_non_release_requests() {
    let f = Fixture::start().await;
    let router = &f.router;
    let release = f
        .issue("?operation=release&project=Example&package=pkg")
        .await;
    let rebuild = f.issue(BOUND).await;
    let runservice = f.issue(BOUND_SERVICE).await;
    let body = b"signed release request";
    let signature = release.signature(body);
    for selector in [
        "targetproject=Example",
        "targetrepository=standard",
        "rev=1",
        "setrelease=1",
    ] {
        let path = format!("{WEBHOOK}?id={}&{selector}", release.id);
        let response = invoke(router, &path, &[(SIGNATURE, &signature)], body).await;
        assert_redacted(&response, &release.value);
        assert_redacted(&response, &signature);
        trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");
        for (token, route) in [
            (&rebuild, "/trigger/rebuild"),
            (&runservice, SERVICE_TRIGGER),
        ] {
            let response = token.trigger(router, &format!("{route}?{selector}")).await;
            trigger_error(&response, StatusCode::BAD_REQUEST, "invalid_parameter");
        }
    }

    SourceApi::call_on(
        router,
        Method::PUT,
        "/source/Example/pkg/payload",
        Some(ADMIN),
        "release source\n",
    )
    .await
    .assert_status(StatusCode::OK);
    for path in ["/trigger", "/trigger/release"] {
        trigger_error(
            &release.trigger(router, path).await,
            StatusCode::NOT_FOUND,
            "no_release_target_found",
        );
    }
    trigger_error(
        &release.signed(router, WEBHOOK, SIGNATURE, body).await,
        StatusCode::NOT_FOUND,
        "no_release_target_found",
    );
    for token in [&release, &rebuild, &runservice] {
        f.assert_unused(token).await;
    }
    f.close().await;
}

#[tokio::test]
async fn runservice_routes_persist_real_reruns_and_share_signed_dedupe() {
    let f = Fixture::start().await;
    let router = &f.router;
    SourceApi::call_on(
        router,
        Method::PUT,
        "/source/Example/_meta",
        Some(ADMIN),
        format!("<project>{MAINTAINER}</project>"),
    )
    .await
    .assert_ok();
    f.put_service().await;
    let bound = f.issue(BOUND_SERVICE).await;
    let global = f.issue("").await;
    let package_id = f.metadata(&bound).await.1.expect("bound package ID");
    let initial = f.revisions(package_id).await;
    assert_eq!(initial.len(), 2);
    assert!(initial[1].task_id.is_some(), "the uploaded plan is active");

    global
        .trigger(router, "/trigger?project=Example&package=pkg")
        .await
        .assert_ok();
    bound
        .trigger(router, "/trigger/runservice?project=Example&package=pkg")
        .await
        .assert_ok();
    let body = b"{\"delivery\":\"unique webhook body\"}";
    let response = bound.signed(router, WEBHOOK, HUB, body).await;
    assert_redacted(&response, "unique webhook body");
    response.assert_ok();
    trigger_error(
        &bound.signed(router, SERVICE_TRIGGER, PAGURE, body).await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );

    let revisions = f.revisions(package_id).await;
    let [payload, plan, generic, dedicated, signed] = revisions.as_slice() else {
        panic!("expected initial sources and exactly three reruns, got {revisions:?}");
    };
    assert_eq!([payload, plan], [&initial[0], &initial[1]]);
    for (revision, number) in [(generic, 3), (dedicated, 4), (signed, 5)] {
        revision.assert_rerun(number);
    }
    assert_ne!(plan.mark, generic.mark);
    assert_ne!(generic.mark, dedicated.mark);
    assert_ne!(dedicated.mark, signed.mark);
    assert!(
        f.control.take_calls().is_empty(),
        "runservice is not rebuild"
    );

    let digest: [u8; 32] = Sha256::digest(body).into();
    for (token, expected) in [
        (&global, &[None][..]),
        (&bound, &[None, Some(digest.as_slice())][..]),
    ] {
        let audits = f.audit(token).await;
        assert_eq!(audits.len(), expected.len());
        assert_eq!(
            f.metadata(token).await.2,
            audits.last().map(|audit| audit.started_at)
        );
        for (invocation, expected_digest) in audits.iter().zip(expected) {
            assert_eq!(invocation.package_id, Some(package_id));
            assert_eq!(invocation.project_id, None);
            assert_eq!(invocation.result, "succeeded");
            assert!(invocation.finished_at >= Some(invocation.started_at));
            assert_eq!(invocation.message_digest.as_deref(), *expected_digest);
        }
    }
    f.close().await;
}

#[tokio::test]
async fn runservice_rejects_redirects_and_rechecks_owner_before_admission() {
    let f = Fixture::start().await;
    let router = &f.router;
    let token = f.issue(BOUND_SERVICE).await;
    let global = f.issue("").await;
    for (issued, query, status, code) in [
        (
            &global,
            "?project=Example",
            StatusCode::BAD_REQUEST,
            "missing_parameter",
        ),
        (
            &global,
            "?package=pkg",
            StatusCode::BAD_REQUEST,
            "missing_parameter",
        ),
        (
            &global,
            "?project=Example&package=missing",
            StatusCode::NOT_FOUND,
            "unknown_package",
        ),
        (
            &token,
            "?project=Other",
            StatusCode::FORBIDDEN,
            "invalid_token",
        ),
        (
            &token,
            "?package=other",
            StatusCode::FORBIDDEN,
            "invalid_token",
        ),
        (
            &token,
            "?package=pkg:flavor",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &token,
            "?repository=standard",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &token,
            "?architecture=x86_64",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
    ] {
        trigger_error(
            &issued
                .trigger(router, &format!("{SERVICE_TRIGGER}{query}"))
                .await,
            status,
            code,
        );
    }
    let body = b"signed request";
    trigger_error(
        &global.signed(router, WEBHOOK, SIGNATURE, body).await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    let signature = token.signature(body);
    let response = invoke(
        router,
        &format!("{WEBHOOK}?id={}&project=Example&package=pkg", token.id),
        &[(SIGNATURE, &signature)],
        body,
    )
    .await;
    assert_redacted(&response, &token.value);
    assert_redacted(&response, &signature);
    trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");

    for (options, status, code) in [
        ("", StatusCode::FORBIDDEN, "permission_denied"),
        (
            "<access><disable/></access>",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            r#"<person userid="alice" role="maintainer"/><lock><enable/></lock>"#,
            StatusCode::FORBIDDEN,
            "locked",
        ),
    ] {
        f.put_project(options).await;
        trigger_error(&token.trigger(router, SERVICE_TRIGGER).await, status, code);
    }
    f.assert_unused(&token).await;
    f.assert_unused(&global).await;
    f.close().await;
}

#[tokio::test]
async fn runservice_finishes_after_disconnect_and_revocation_without_unlocking_dispatch() {
    let f = Fixture::start().await;
    f.put_service().await;
    let token = f.issue(BOUND_SERVICE).await;
    let package_id = f.metadata(&token).await.1.expect("bound package ID");
    let mut block = f.pool().begin().await.expect("begin dispatch gate");
    sqlx::query("LOCK TABLE source_revisions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *block)
        .await
        .expect("pause real source dispatch before revision access");

    timeout(DEADLINE, async {
        let mut request = pin!(token.trigger(&f.router, SERVICE_TRIGGER));
        wait_until_blocked(&mut block, request.as_mut()).await;
        let audits = f.audit(&token).await;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].result, "started");
        assert_eq!(f.metadata(&token).await.2, Some(audits[0].started_at));
    })
    .await
    .expect("admission must commit before dispatch accesses sources");

    let metadata = advisory::try_session_lock(f.source.db(), "source-meta", "Example")
        .await
        .expect("probe project metadata lock");
    assert!(metadata.is_none(), "disconnect released the dispatch lock");
    let response = timeout(
        DEADLINE,
        manage(
            &f.router,
            Method::DELETE,
            &format!("{ALICE_TOKENS}/{}", token.id),
            ALICE,
            "",
        ),
    )
    .await
    .expect("revocation must not wait for accepted source dispatch");
    assert_redacted(&response, &token.value);
    response.assert_ok();
    block.rollback().await.expect("let dispatch continue");
    let settled = timeout(DEADLINE, async {
        loop {
            let audits = f.audit(&token).await;
            assert_eq!(audits.len(), 1);
            if audits[0].finished_at.is_some() {
                break audits;
            }
        }
    })
    .await
    .expect("accepted runservice must settle after disconnect");
    assert_eq!(settled[0].result, "succeeded");
    assert_eq!(f.metadata(&token).await.2, Some(settled[0].started_at));
    trigger_error(
        &token.trigger(&f.router, SERVICE_TRIGGER).await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    assert_eq!(f.audit(&token).await, settled);
    let revisions = f.revisions(package_id).await;
    assert_eq!(revisions.len(), 3);
    revisions[2].assert_rerun(3);
    f.close().await;
}

#[tokio::test]
async fn rebuild_rechecks_owner_permissions_visibility_and_target_scope() {
    let f = Fixture::start().await;
    let router = &f.router;
    let token = f.issue(BOUND).await;
    let global = f.issue(REBUILD).await;
    for (issued, query, status, code) in [
        (&global, "", StatusCode::BAD_REQUEST, "invalid_parameter"),
        (
            &global,
            "?project=Missing",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            &token,
            "?package=other",
            StatusCode::FORBIDDEN,
            "invalid_token",
        ),
        (
            &token,
            "?repository=missing",
            StatusCode::NOT_FOUND,
            "unknown_repository",
        ),
        (
            &token,
            "?repository=extra&arch=aarch64",
            StatusCode::BAD_REQUEST,
            "unknown_arch",
        ),
        (
            &token,
            "?repository=standard&filter_source_repository=extra",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            &token,
            "?arch=x86_64&architecture=aarch64",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
    ] {
        trigger_error(
            &issued
                .trigger(router, &format!("/trigger/rebuild{query}"))
                .await,
            status,
            code,
        );
    }
    for (options, status, code) in [
        ("", StatusCode::FORBIDDEN, "permission_denied"),
        (
            "<access><disable/></access>",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "<person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock>",
            StatusCode::FORBIDDEN,
            "locked",
        ),
    ] {
        f.put_project(options).await;
        trigger_error(&token.trigger(router, "/trigger").await, status, code);
        if status == StatusCode::NOT_FOUND {
            let response = manage(router, Method::GET, ALICE_TOKENS, ALICE, "").await;
            let list = token_list(&response, &token);
            let entry = list
                .root_element()
                .first_element_child()
                .expect("hidden token entry");
            assert_eq!(entry.attribute("id"), Some(token.id.to_string().as_str()));
            assert_eq!(entry.attribute("project"), None);
            assert_eq!(entry.attribute("package"), None);
        }
    }
    SourceApi::call_on(
        router,
        Method::POST,
        "/source/Example?cmd=unlock&comment=restore",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    let (owner, _, _) = f.metadata(&token).await;
    let mut tx = f.pool().begin().await.expect("suspend token owner");
    PgUsers
        .set_suspended(&mut tx, owner, Suspension::Suspend)
        .await
        .expect("record owner suspension");
    tx.commit().await.expect("commit owner suspension");
    trigger_error(
        &token.trigger(router, "/trigger").await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    f.assert_unused(&token).await;
    f.assert_unused(&global).await;

    let mut tx = f.pool().begin().await.expect("restore token owner");
    PgUsers
        .set_suspended(&mut tx, owner, Suspension::Lift)
        .await
        .expect("lift owner suspension");
    tx.commit().await.expect("commit restored owner");
    token.trigger(router, "/trigger").await.assert_ok();
    let response = invoke(router, "/trigger/rebuild", &[(GITLAB, &token.value)], b"").await;
    assert_redacted(&response, &token.value);
    response.assert_ok();
    global
        .trigger(router, "/trigger?project=Example&repository=extra")
        .await
        .assert_ok();
    let calls = f.control.take_calls();
    let [
        Call::Rebuild(first),
        Call::Rebuild(second),
        Call::Rebuild(project),
    ] = calls.as_slice()
    else {
        panic!("expected two package rebuilds and one project rebuild, got {calls:?}");
    };
    assert_eq!(first, second, "ordinary triggers may repeat");
    assert_eq!(first.packages, vec!["pkg".parse().expect("package name")]);
    assert_eq!(project.project.as_str(), "Example");
    assert_eq!(
        project.repository.as_ref().map(|repo| repo.as_str()),
        Some("extra")
    );
    assert!(project.packages.is_empty(), "whole-project rebuild");
    let audit = f.audit(&token).await;
    let (_, package_id, triggered_at) = f.metadata(&token).await;
    assert_eq!(audit.len(), 2);
    assert_eq!(triggered_at, Some(audit[1].started_at));
    for invocation in audit {
        assert_eq!(invocation.result, "succeeded");
        assert!(invocation.finished_at >= Some(invocation.started_at));
        assert_eq!(invocation.package_id, package_id);
        assert_eq!(invocation.project_id, None);
        assert_eq!(invocation.message_digest, None);
    }
    let project_audit = f.audit(&global).await;
    assert!(project_audit[0].project_id.is_some());
    assert_eq!(project_audit[0].package_id, None);
    let response = manage(router, Method::GET, ALICE_TOKENS, ALICE, "").await;
    let list = token_list(&response, &token);
    let entry = list
        .root_element()
        .first_element_child()
        .expect("triggered token");
    assert!(
        entry
            .attribute("triggered_at")
            .is_some_and(|timestamp| !timestamp.is_empty())
    );
    f.close().await;
}

#[tokio::test]
async fn signed_replay_is_atomic_for_identical_bytes_and_expires_after_the_full_window() {
    let f = Fixture::start().await;
    let router = &f.router;
    let token = f.issue(BOUND).await;
    let body = b"{\"webhook\":true}\n";
    let (first, second) = tokio::join!(
        token.signed(router, WEBHOOK, SIGNATURE, body),
        token.signed(router, "/trigger/rebuild", HUB, body),
    );
    let (accepted, duplicate) = if first.status == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    accepted.assert_ok();
    trigger_error(&duplicate, StatusCode::CONFLICT, "duplicate_trigger");
    assert_eq!(
        f.control.take_calls().len(),
        1,
        "one dispatch despite two attempts"
    );
    let initial = f.audit(&token).await;
    let initial_time = f.metadata(&token).await.2;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial_time, Some(initial[0].started_at));
    let digest: [u8; 32] = Sha256::digest(body).into();
    assert_eq!(
        initial[0].message_digest.as_deref(),
        Some(digest.as_slice())
    );
    assert_eq!(initial[0].result, "succeeded");

    // Seed audit fixtures rather than rewriting immutable accepted invocations or sleeping.
    let (_, package_id, _) = f.metadata(&token).await;
    for (body, age_seconds) in [(&b"fresh"[..], 4 * 60), (&b"expired"[..], 6 * 60)] {
        let digest: [u8; 32] = Sha256::digest(body).into();
        sqlx::query(
            "INSERT INTO trigger_invocations (token_id, package_id, started_at, message_digest)
             VALUES ($1, $2, clock_timestamp() - ($3::int * interval '1 second'), $4)",
        )
        .bind(token.id)
        .bind(package_id)
        .bind(age_seconds)
        .bind(digest.as_slice())
        .execute(f.pool())
        .await
        .expect("seed aged signed invocation");
    }
    trigger_error(
        &token.signed(router, WEBHOOK, PAGURE, b"fresh").await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );
    assert_eq!(
        f.metadata(&token).await.2,
        initial_time,
        "duplicate moved activity"
    );
    assert!(
        f.control.take_calls().is_empty(),
        "duplicate dispatched again"
    );
    token
        .signed(router, WEBHOOK, PAGURE, b"expired")
        .await
        .assert_ok();
    let audit = f.audit(&token).await;
    assert_eq!(audit.len(), 4, "no audit entry for either duplicate");
    assert_eq!(audit[3].result, "succeeded");
    assert_eq!(f.metadata(&token).await.2, Some(audit[3].started_at));
    assert_eq!(f.control.take_calls().len(), 1);
    let another_token = f.issue(BOUND).await;
    another_token
        .signed(router, WEBHOOK, SIGNATURE, body)
        .await
        .assert_ok();
    assert_eq!(f.audit(&another_token).await[0].result, "succeeded");
    assert_eq!(f.control.take_calls().len(), 1, "replay scope is per token");
    f.close().await;
}

#[tokio::test]
async fn rotation_reseals_disabled_tokens_and_tampering_is_rejected_without_admission() {
    let f = Fixture::start().await;
    let token = f.issue(BOUND).await;
    let item = format!("{ALICE_TOKENS}/{}", token.id);
    manage(
        &f.router,
        Method::PUT,
        &item,
        ALICE,
        r#"<token enabled="false"/>"#,
    )
    .await
    .assert_ok();

    let new_only = f.replica(&[NEW]);
    assert!(
        new_only.check_trigger_keys().await.is_err(),
        "disabled old token still needs its key"
    );
    let old_peer = f.issue(BOUND).await;
    let both = f.replica(&[OLD, NEW]);
    both.check_trigger_keys()
        .await
        .expect("old key still readable");
    let rotating = both.router();
    old_peer
        .signed(&rotating, WEBHOOK, HUB, b"old seal")
        .await
        .assert_ok();
    manage(
        &rotating,
        Method::DELETE,
        &format!("{ALICE_TOKENS}/{}", old_peer.id),
        ALICE,
        "",
    )
    .await
    .assert_ok();
    manage(
        &rotating,
        Method::PUT,
        &item,
        ALICE,
        r#"<token description="rotated"/>"#,
    )
    .await
    .assert_ok();
    new_only
        .check_trigger_keys()
        .await
        .expect("old key can now retire");
    let router = new_only.router();
    trigger_error(
        &token.signed(&router, WEBHOOK, SIGNATURE, b"disabled").await,
        StatusCode::FORBIDDEN,
        "not_enabled_token",
    );
    manage(
        &router,
        Method::PUT,
        &item,
        ALICE,
        r#"<token enabled="true"/>"#,
    )
    .await
    .assert_ok();
    token
        .signed(&router, WEBHOOK, SIGNATURE, b"with new ring")
        .await
        .assert_ok();
    assert_eq!(f.control.take_calls().len(), 2);
    let audit = f.audit(&token).await;
    let activity = f.metadata(&token).await.2;

    let second = issue(&router, ALICE, ALICE_TOKENS, BOUND).await;
    sqlx::query(
        "UPDATE trigger_tokens t SET ciphertext=s.ciphertext, nonce=s.nonce
         FROM trigger_tokens s WHERE t.id=$1 AND s.id=$2",
    )
    .bind(token.id)
    .bind(second.id)
    .execute(f.pool())
    .await
    .expect("substitute seal from another token with the same scope");
    let response = token
        .signed(&router, WEBHOOK, SIGNATURE, b"swapped seal")
        .await;
    assert_redacted(&response, &second.value);
    trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");
    let swapped_key_signature = second.signature(b"swapped seal");
    let response = invoke(
        &router,
        &format!("{WEBHOOK}?id={}", token.id),
        &[(SIGNATURE, &swapped_key_signature)],
        b"swapped seal",
    )
    .await;
    for secret in [&token.value, &second.value, &swapped_key_signature] {
        assert_redacted(&response, secret);
    }
    trigger_error(&response, StatusCode::FORBIDDEN, "invalid_token");
    assert_eq!(f.audit(&token).await, audit);
    assert_eq!(f.metadata(&token).await.2, activity);
    assert!(f.control.take_calls().is_empty());

    let no_keys = f.source.replica(&f.source.trigger_config(None)).router();
    let response = token.trigger(&no_keys, "/trigger").await;
    trigger_error(
        &response,
        StatusCode::SERVICE_UNAVAILABLE,
        "tokens_unavailable",
    );
    manage(
        &no_keys,
        Method::POST,
        &format!("{ALICE_TOKENS}{REBUILD}"),
        ALICE,
        "",
    )
    .await
    .assert_error(StatusCode::SERVICE_UNAVAILABLE, "tokens_unavailable");
    f.close().await;
}

#[tokio::test]
async fn committed_disable_and_revoke_win_against_inflight_admission() {
    let f = Fixture::start().await;
    for (change, code) in [
        (TokenChange::Disable, "not_enabled_token"),
        (TokenChange::Revoke, "invalid_token"),
    ] {
        let token = f.issue(BOUND).await;
        let (owner, _, _) = f.metadata(&token).await;
        let mut edit = f.pool().begin().await.expect("begin competing token edit");
        PgTriggerTokens
            .update(
                &mut edit,
                owner,
                token.id.try_into().expect("positive token ID"),
                change,
            )
            .await
            .expect("take token write lock before admission");
        let response = timeout(DEADLINE, async {
            let mut invoke = pin!(token.trigger(&f.router, "/trigger"));
            wait_until_blocked(&mut edit, invoke.as_mut()).await;
            edit.commit()
                .await
                .expect("commit token edit before admission");
            invoke.await
        })
        .await
        .expect("waiting for admission to race the token edit");
        trigger_error(&response, StatusCode::FORBIDDEN, code);
        f.assert_unused(&token).await;
    }
    f.close().await;
}

#[tokio::test]
async fn revocation_after_admission_does_not_cancel_or_block_an_accepted_rebuild() {
    let f = Fixture::start().await;
    let token = f.issue(BOUND).await;
    let config = f.source.trigger_config(Some(ORIGINAL_RING));
    let gate = Arc::new(BuildGate::default());
    let router = f
        .source
        .replica(&config)
        .with_build_control(gate.clone())
        .router();
    let response = timeout(DEADLINE, async {
        let mut invoke = pin!(token.trigger(&router, "/trigger"));
        tokio::select! {
            response = invoke.as_mut() => panic!("rebuild returned {} before dispatch", response.status),
            () = gate.entered.notified() => {}
        }
        let audit = f.audit(&token).await;
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].result, "started");
        assert_eq!(f.metadata(&token).await.2, Some(audit[0].started_at));
        let item = format!("{ALICE_TOKENS}/{}", token.id);
        manage(&f.router, Method::DELETE, &item, ALICE, "").await.assert_ok();
        gate.release.notify_one();
        invoke.await
    })
    .await
    .expect("revocation must not wait for accepted dispatch");
    response.assert_ok();
    let audit = f.audit(&token).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].result, "succeeded");
    trigger_error(
        &token.trigger(&f.router, "/trigger").await,
        StatusCode::FORBIDDEN,
        "invalid_token",
    );
    assert_eq!(f.audit(&token).await.len(), 1);
    f.close().await;
}

#[tokio::test]
async fn replacing_the_package_before_admission_cannot_rebuild_its_new_identity() {
    package_replacement_cannot_redirect(BOUND, "/trigger").await;
}

#[tokio::test]
async fn replacing_the_package_before_admission_cannot_runservice_on_its_new_identity() {
    package_replacement_cannot_redirect(BOUND_SERVICE, SERVICE_TRIGGER).await;
}

#[tokio::test]
async fn replacing_the_package_before_admission_cannot_sync_its_new_identity() {
    package_replacement_cannot_redirect(BOUND_PACKAGE_SYNC, SCM_TRIGGER).await;
}

async fn package_replacement_cannot_redirect(query: &str, route: &str) {
    let f = Fixture::start().await;
    let token = f.issue(query).await;
    let (_, package, _) = f.metadata(&token).await;
    let package_id = package.expect("bound package ID");
    let mut replace = f.pool().begin().await.expect("begin metadata change");
    advisory::xact_lock(&mut replace, "source-meta", "Example")
        .await
        .expect("hold project metadata lock used by normal delete");
    let response = timeout(DEADLINE, async {
        let mut invoke = pin!(token.trigger(&f.router, route));
        wait_until_blocked(&mut replace, invoke.as_mut()).await;
        f.assert_unused(&token).await;
        let old = PgPackages
            .lock(&mut replace, package_id)
            .await
            .expect("read original package");
        PgPackages
            .soft_delete(&mut replace, package_id)
            .await
            .expect("archive original package");
        let new = PgPackages
            .create(&mut replace, old.project_id, &old.name)
            .await
            .expect("recreate same name with a different package ID");
        assert_ne!(new.id, old.id);
        replace
            .commit()
            .await
            .expect("publish same-name replacement");
        invoke.await
    })
    .await
    .expect("wait for package replacement and trigger");
    trigger_error(&response, StatusCode::NOT_FOUND, "not_found");
    trigger_error(
        &token.trigger(&f.router, route).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    f.assert_unused(&token).await;
    f.close().await;
}

#[tokio::test]
async fn failed_dispatch_keeps_admission_time_and_settles_once_as_failed() {
    let f = Fixture::start().await;
    let token = f.issue(BOUND).await;
    let config = f.source.trigger_config(Some(ORIGINAL_RING));
    let no_backend = f.source.replica(&config).router();
    let body = b"dispatch unavailable";
    trigger_error(
        &token.signed(&no_backend, WEBHOOK, SIGNATURE, body).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    );
    let audit = f.audit(&token).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].result, "failed");
    assert!(audit[0].finished_at >= Some(audit[0].started_at));
    assert_eq!(f.metadata(&token).await.2, Some(audit[0].started_at));
    trigger_error(
        &token.signed(&f.router, WEBHOOK, SIGNATURE, body).await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );
    assert_eq!(f.audit(&token).await, audit);
    assert!(
        f.control.take_calls().is_empty(),
        "failed dispatch was replayed"
    );

    let service = f.issue(BOUND_SERVICE).await;
    let response = service.signed(&f.router, WEBHOOK, SIGNATURE, body).await;
    trigger_error(&response, StatusCode::NOT_FOUND, "not_found");
    let (_, package_id, activity) = f.metadata(&service).await;
    let audits = f.audit(&service).await;
    let [failed] = audits.as_slice() else {
        panic!("expected exactly one admitted runservice, got {audits:?}");
    };
    assert_eq!(failed.package_id, package_id);
    assert_eq!(failed.result, "failed");
    assert_eq!(activity, Some(failed.started_at));
    assert!(failed.finished_at >= Some(failed.started_at));
    trigger_error(
        &service.signed(&f.router, SERVICE_TRIGGER, HUB, body).await,
        StatusCode::CONFLICT,
        "duplicate_trigger",
    );
    assert_eq!(f.audit(&service).await, audits);
    assert!(
        f.revisions(package_id.expect("bound package ID"))
            .await
            .is_empty(),
        "an inactive plan must not create a revision"
    );
    f.close().await;
}

#[derive(Default)]
struct BuildGate {
    entered: Notify,
    release: Notify,
}

impl BuildCommands for BuildGate {
    fn preview<'a>(
        &'a self,
        _: BuildControlAction,
        _: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<BuildControlPlan, BackendError>> {
        panic!("rebuild trigger cannot preview a build command");
    }

    fn execute<'a>(
        &'a self,
        _: &'a BuildControlPlan,
    ) -> BoxFuture<'a, Result<ControlExecution, BackendError>> {
        panic!("rebuild trigger cannot execute a build control plan");
    }

    fn rebuild<'a>(&'a self, _: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        })
    }

    fn abort<'a>(&'a self, _: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot abort a build");
    }

    fn abort_running<'a>(
        &'a self,
        _: &'a BuildControlQuery,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot abort a running build");
    }

    fn wipe<'a>(&'a self, _: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot wipe a build");
    }

    fn restart<'a>(&'a self, _: &'a BuildControlQuery) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot restart a build");
    }

    fn sysrq<'a>(
        &'a self,
        _: &'a BuildControlQuery,
        _: SysrqKey,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot send SysRq");
    }

    fn unpublish<'a>(
        &'a self,
        _: &'a Prp,
        _: Option<&'a Arch>,
        _: &'a [MultibuildName],
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        panic!("rebuild trigger cannot unpublish a repository");
    }
}

async fn wait_until_blocked(
    blocker: &mut PgTransaction<'_>,
    request: std::pin::Pin<&mut impl Future<Output = TestResponse>>,
) {
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **blocker)
        .await
        .expect("identify PostgreSQL lock holder");
    tokio::select! {
        response = request => panic!("request returned {} before the intended lock boundary", response.status),
        () = async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks
                 WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&mut **blocker)
            .await
            .expect("observe PostgreSQL lock dependency")
            {
                // Each database round trip lets the request proceed toward the lock.
            }
        } => {}
    }
}
