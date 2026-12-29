#[path = "support/source.rs"]
pub mod support;

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{Body, Bytes},
    http::{Method, Request, StatusCode, header},
};
use obsr_api::SccPolicyCapabilities;
use obsr_model::{
    events::{EventPayload, SccPolicyChangedV1},
    scc::PolicyRevision,
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use tokio::sync::Barrier;

const PROJECT: &str = "Demo";
const META: &str = "/source/Demo/_meta";
const TARGET: &str = "Demo/standard/x86_64";
const FULL: SccPolicyCapabilities = SccPolicyCapabilities {
    observe: true,
    bounded: true,
    rpm_interface_v1: true,
};

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = api
            .send(
                Request::get("/ui-api/v1/session")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("session request"),
            )
            .await;
        session.assert_status(StatusCode::OK);
        let body: Value = serde_json::from_slice(&session.body).expect("session JSON");
        let csrf = body["csrf_token"].as_str().expect("CSRF token").to_owned();
        Self { cookie, csrf }
    }
}

#[derive(Clone, Copy)]
enum Client<'a> {
    Bearer(&'a str),
    Ui(&'a Browser),
    UiWithoutCsrf(&'a Browser),
}

impl Client<'_> {
    fn request(self, method: Method, project: &str) -> axum::http::request::Builder {
        let namespace = match self {
            Self::Bearer(_) => "obsr",
            Self::Ui(_) | Self::UiWithoutCsrf(_) => "ui-api",
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/{namespace}/v1/projects/{project}/scc-policy"));
        match self {
            Self::Bearer(token) => request.header(header::AUTHORIZATION, format!("Bearer {token}")),
            Self::Ui(browser) => request
                .header(header::COOKIE, &browser.cookie)
                .header("x-csrf-token", &browser.csrf),
            Self::UiWithoutCsrf(browser) => request.header(header::COOKIE, &browser.cookie),
        }
    }

    fn get(self, project: &str) -> Request<Body> {
        self.request(Method::GET, project)
            .body(Body::empty())
            .expect("SCC policy GET")
    }

    fn put(self, project: &str, etag: Option<&str>, explicit: &Value) -> Request<Body> {
        let mut request = self
            .request(Method::PUT, project)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(etag) = etag {
            request = request.header(header::IF_MATCH, etag);
        }
        request
            .body(Body::from(explicit.to_string()))
            .expect("SCC policy PUT")
    }

    async fn replace(self, api: &SourceApi, previous: &View, explicit: &Value) -> View {
        View::read(
            &api.send(self.put(PROJECT, Some(&previous.etag), explicit))
                .await,
        )
    }

    fn assert_error(self, response: &TestResponse, status: StatusCode, code: &str) {
        match self {
            Self::Bearer(_) => response.assert_error(status, code),
            Self::Ui(_) | Self::UiWithoutCsrf(_) => {
                response.assert_status(status);
                assert_eq!(
                    response.headers[header::CONTENT_TYPE],
                    "application/problem+json"
                );
                let problem: Value =
                    serde_json::from_slice(&response.body).expect("SCC policy problem JSON");
                assert_eq!(problem["status"], status.as_u16());
                assert_eq!(problem["code"], code, "{problem}");
            }
        }
        assert!(!response.headers.contains_key(header::ETAG));
    }
}

#[derive(Debug, PartialEq, Eq)]
struct View {
    etag: String,
    body: Value,
}

impl View {
    fn read(response: &TestResponse) -> Self {
        response.assert_status(StatusCode::OK);
        assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.headers[header::CACHE_CONTROL], "private, no-store");
        let etag = response.headers[header::ETAG]
            .to_str()
            .expect("SCC policy ETag");
        assert!(etag.len() > 2 && etag.starts_with('"') && etag.ends_with('"'));
        Self {
            etag: etag.to_owned(),
            body: serde_json::from_slice(&response.body).expect("SCC policy JSON"),
        }
    }

    fn assert_policy(
        &self,
        revision: i64,
        effective_revision: i64,
        explicit: &Value,
        effective: &Value,
    ) {
        assert_eq!(
            self.body,
            json!({
                "revision": revision,
                "effective_revision": effective_revision,
                "explicit": explicit,
                "effective": effective,
            })
        );
    }
}

fn defaults() -> Value {
    json!({
        "mode": "legacy",
        "max_waves": 2,
        "on_limit": "held",
        "equivalence": "meta",
        "scope": "internal",
        "internal_edges": [],
        "downstream_edges": [],
        "required_local_producers": [],
    })
}

fn edge(target: &str, consumer: &str) -> Value {
    json!({"target": target, "producer": "lib:runtime", "binary": "libdemo1", "consumer": consumer})
}

async fn set_meta(api: &SourceApi, project: &str, xml: &'static str) {
    api.call(
        Method::PUT,
        &format!("/source/{project}/_meta"),
        Some(ADMIN),
        xml,
    )
    .await
    .assert_ok();
}

async fn read_meta(api: &SourceApi) -> Bytes {
    let response = api.call(Method::GET, META, Some(ADMIN), "").await;
    response.assert_status(StatusCode::OK);
    response.body
}

async fn fixture() -> SourceApi {
    let api = SourceApi::configured(None, |api, _| api.with_scc_policy_capabilities(FULL)).await;
    seed_project(&api).await;
    api
}

async fn seed_project(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    set_meta(
        api,
        PROJECT,
        r#"<project><title>Demo build policy</title><description>Keep the OBS metadata</description><person userid="alice" role="maintainer"/><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
}

async fn project_id(api: &SourceApi) -> i64 {
    sqlx::query_scalar("SELECT id FROM projects WHERE name = $1 AND deleted_at IS NULL")
        .bind(PROJECT)
        .fetch_one(api.db().pool())
        .await
        .expect("live SCC policy test project")
}

async fn audit(api: &SourceApi, project_id: i64) -> Vec<(i64, String, Value, Value)> {
    sqlx::query_as(
        "SELECT revision, actor, before_options, after_options FROM scc_project_policy_audit
         WHERE project_id = $1 ORDER BY revision",
    )
    .bind(project_id)
    .fetch_all(api.db().pool())
    .await
    .expect("read SCC policy audit")
}

async fn assert_events(api: &SourceApi, project_id: i64, revisions: &[i64]) {
    let events: Vec<(i16, Value)> =
        sqlx::query_as("SELECT version, payload FROM events WHERE kind = $1 ORDER BY id")
            .bind(SccPolicyChangedV1::TYPE)
            .fetch_all(api.db().pool())
            .await
            .expect("read SCC policy outbox");
    let expected: Vec<_> = revisions
        .iter()
        .map(|&revision| {
            let event = SccPolicyChangedV1::new(
                project_id,
                PROJECT.parse().expect("project name"),
                PolicyRevision(revision),
            );
            (
                i16::try_from(SccPolicyChangedV1::VERSION).expect("event schema version"),
                serde_json::to_value(event).expect("SCC outbox event JSON"),
            )
        })
        .collect();
    assert_eq!(events, expected);
}

fn deployment_evidence() -> Value {
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("UTC clock after Unix epoch")
        .as_secs();
    let deployment = "test-scc-deployment";
    let group = |id: &str, evidence: Value| {
        json!({
            "expected": [id],
            "reports": [{"id": id, "deployment": deployment, "evidence": evidence}],
        })
    };
    json!({
        "version": 1,
        "deployment": deployment,
        "issued_at": issued_at,
        "expires_at": issued_at + 300,
        "schedulers": {
            "expected": ["scheduler-a", "scheduler-b"],
            "reports": [
                {
                    "id": "scheduler-a",
                    "deployment": deployment,
                    "evidence": {"observe": true, "bounded": true},
                },
                {
                    "id": "scheduler-b",
                    "deployment": deployment,
                    "evidence": {"observe": true, "bounded": true},
                },
            ],
        },
        "repository_shards": group("repo-a", json!({"status": 204, "scheduler_headers": ["1"]})),
        "dispatchers": group("dispatcher-a", json!({"private_view_isolation": true})),
        "publishers": group("publisher-a", json!({"private_view_isolation": true})),
        "other_isolation": {"expected": [], "reports": []},
    })
}

fn write_evidence(path: &Path, evidence: &Value) {
    let bytes = serde_json::to_vec(evidence).expect("encode SCC evidence");
    fs::write(path, bytes).expect("write SCC evidence");
}

async fn assert_unavailable(
    api: &SourceApi,
    clients: [Client<'_>; 2],
    current: &View,
    proposals: &[&Value],
) {
    for client in clients {
        for options in proposals {
            let response = api
                .send(client.put(PROJECT, Some(&current.etag), options))
                .await;
            client.assert_error(
                &response,
                StatusCode::CONFLICT,
                "scc_capability_unavailable",
            );
        }
        assert_eq!(current, &View::read(&api.send(client.get(PROJECT)).await));
    }
}

async fn projects_snapshot(api: &SourceApi) -> Vec<Value> {
    sqlx::query_scalar("SELECT to_jsonb(p) FROM projects p ORDER BY p.id")
        .fetch_all(api.db().pool())
        .await
        .expect("read all Project rows")
}

async fn other_events(api: &SourceApi) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM events WHERE kind <> $1 ORDER BY id")
        .bind(SccPolicyChangedV1::TYPE)
        .fetch_all(api.db().pool())
        .await
        .expect("read non-SCC outbox events")
}

#[tokio::test]
async fn policy_round_trips_across_entries_and_audits_only_real_changes() {
    let api = fixture().await;
    let maintainer = Browser::login(&api, ALICE).await;
    let administrator = Browser::login(&api, ADMIN).await;
    let bearer = Client::Bearer(ALICE);
    let ui = Client::Ui(&maintainer);
    let admin = Client::Ui(&administrator);
    let original_meta = read_meta(&api).await;
    let id = project_id(&api).await;
    let empty = json!({});
    let default = defaults();

    let initial = View::read(&api.send(bearer.get(PROJECT)).await);
    initial.assert_policy(0, 0, &empty, &default);
    assert_eq!(initial, View::read(&api.send(ui.get(PROJECT)).await));
    assert_eq!(bearer.replace(&api, &initial, &empty).await, initial);
    assert!(audit(&api, id).await.is_empty());
    assert_events(&api, id, &[]).await;

    let observe = json!({"mode": "observe", "max_waves": 1});
    let observed = bearer.replace(&api, &initial, &observe).await;
    let mut effective = default.clone();
    effective["mode"] = json!("observe");
    effective["max_waves"] = json!(1);
    observed.assert_policy(1, 1, &observe, &effective);
    assert_ne!(observed.etag, initial.etag);
    assert_eq!(observed, View::read(&api.send(ui.get(PROJECT)).await));

    let held = json!({"mode": "bounded"});
    let bounded = ui.replace(&api, &observed, &held).await;
    effective["mode"] = json!("bounded");
    effective["max_waves"] = json!(2);
    bounded.assert_policy(2, 2, &held, &effective);
    assert_ne!(bounded.etag, observed.etag);
    assert_eq!(bounded, View::read(&api.send(bearer.get(PROJECT)).await));

    let discard = json!({
        "mode": "bounded",
        "max_waves": 16,
        "on_limit": "discard",
        "equivalence": "rpm-interface-v1",
        "scope": "internal-and-downstream",
        "internal_edges": [edge(TARGET, "loop-member")],
        "downstream_edges": [edge(TARGET, "downstream")],
        "required_local_producers": [{"target": TARGET, "producer": "lib:runtime"}],
    });
    let discarded = bearer.replace(&api, &bounded, &discard).await;
    discarded.assert_policy(3, 3, &discard, &discard);
    assert_ne!(discarded.etag, bounded.etag);
    assert_eq!(discarded, View::read(&api.send(ui.get(PROJECT)).await));
    assert_eq!(admin.replace(&api, &discarded, &discard).await, discarded);
    admin.assert_error(
        &api.send(admin.put(PROJECT, Some(&bounded.etag), &empty))
            .await,
        StatusCode::PRECONDITION_FAILED,
        "scc_policy_conflict",
    );
    assert_eq!(discarded, View::read(&api.send(bearer.get(PROJECT)).await));

    let reset = admin.replace(&api, &discarded, &empty).await;
    reset.assert_policy(4, 4, &empty, &default);
    assert_ne!(reset.etag, discarded.etag);
    bearer.assert_error(
        &api.send(bearer.put(PROJECT, Some(&discarded.etag), &empty))
            .await,
        StatusCode::PRECONDITION_FAILED,
        "scc_policy_conflict",
    );
    assert_eq!(bearer.replace(&api, &reset, &empty).await, reset);

    let pinned_defaults = json!({"mode": "legacy", "internal_edges": []});
    let explicit_only = ui.replace(&api, &reset, &pinned_defaults).await;
    explicit_only.assert_policy(5, 4, &pinned_defaults, &default);
    assert_ne!(explicit_only.etag, reset.etag);
    let cleared = bearer.replace(&api, &explicit_only, &empty).await;
    cleared.assert_policy(6, 4, &empty, &default);
    assert_ne!(cleared.etag, explicit_only.etag);
    assert_eq!(cleared, View::read(&api.send(ui.get(PROJECT)).await));
    assert_eq!(read_meta(&api).await, original_meta);

    assert_eq!(
        audit(&api, id).await,
        [
            (1, "alice".to_owned(), empty.clone(), observe.clone()),
            (2, "alice".to_owned(), observe, held.clone()),
            (3, "alice".to_owned(), held, discard.clone()),
            (4, "admin".to_owned(), discard, empty.clone()),
            (
                5,
                "alice".to_owned(),
                empty.clone(),
                pinned_defaults.clone()
            ),
            (6, "alice".to_owned(), pinned_defaults, empty),
        ]
    );
    assert_events(&api, id, &[1, 2, 3, 4]).await;
    api.close().await;
}

#[tokio::test]
async fn policy_rejects_invalid_options_and_requires_a_precondition_on_both_entries() {
    let api = fixture().await;
    let browser = Browser::login(&api, ALICE).await;
    set_meta(
        &api,
        "Foreign",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    let bearer = Client::Bearer(ALICE);
    let initial = View::read(&api.send(bearer.get(PROJECT)).await);
    let foreign = View::read(&api.send(bearer.get("Foreign")).await);
    let weak = format!("W/{}", initial.etag);
    let list = format!("{}, {}", initial.etag, foreign.etag);
    let invalid = [
        json!([]),
        json!({"max_waves": 0}),
        json!({"max_waves": 17}),
        json!({"mode": "observe", "scope": "global"}),
        json!({
            "mode": "observe", "equivalence": "rpm-interface-v1", "scope": "internal",
            "downstream_edges": [edge(TARGET, "downstream")],
        }),
        json!({"downstream_edges": [edge(TARGET, "downstream")]}),
        json!({"internal_edges": [edge("Foreign/standard/x86_64", "client")]}),
        json!({"internal_edges": [edge("Demo/*/x86_64", "client")]}),
        json!({"internal_edges": [edge(TARGET, "client*")]}),
        json!({"required_local_producers": [{"target": TARGET, "producer": "lib:*"}]}),
        json!({"internal_edges": [edge("Demo/standard", "client")]}),
        json!({"internal_edges": [edge("Demo/standard/aarch64", "client")]}),
        json!({"internal_edges": [edge("Demo/missing/x86_64", "client")]}),
        json!({"max_wave": 2}),
    ];
    for client in [bearer, Client::Ui(&browser)] {
        client.assert_error(
            &api.send(client.put(PROJECT, None, &json!({"mode": "observe"})))
                .await,
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
        );
        let mut duplicate_match = client.put(PROJECT, Some(&initial.etag), &json!({}));
        duplicate_match.headers_mut().append(
            header::IF_MATCH,
            initial.etag.parse().expect("current ETag header value"),
        );
        client.assert_error(
            &api.send(duplicate_match).await,
            StatusCode::PRECONDITION_FAILED,
            "scc_policy_conflict",
        );
        for tag in ["*", &weak, &foreign.etag, &list] {
            client.assert_error(
                &api.send(client.put(PROJECT, Some(tag), &json!({"mode": "observe"})))
                    .await,
                StatusCode::PRECONDITION_FAILED,
                "scc_policy_conflict",
            );
        }
        for options in &invalid {
            client.assert_error(
                &api.send(client.put(PROJECT, Some(&initial.etag), options))
                    .await,
                StatusCode::BAD_REQUEST,
                "invalid_scc_policy",
            );
        }
        assert_eq!(initial, View::read(&api.send(client.get(PROJECT)).await));
    }
    let id = project_id(&api).await;
    assert!(audit(&api, id).await.is_empty());
    assert_events(&api, id, &[]).await;
    api.close().await;
}

#[tokio::test]
async fn unavailable_capabilities_block_activation_but_not_read_retry_or_retreat() {
    let api = fixture().await;
    let browser = Browser::login(&api, ALICE).await;
    let bearer = Client::Bearer(ALICE);
    let ui = Client::Ui(&browser);
    let config = api.trigger_config(None);
    let legacy = json!({"mode": "legacy", "equivalence": "rpm-interface-v1"});
    let mut legacy_effective = defaults();
    legacy_effective["equivalence"] = json!("rpm-interface-v1");
    let mut current = View::read(&api.send(bearer.get(PROJECT)).await);

    let production_default = api.replica(&config).router();
    let refused = SourceApi::send_to(
        &production_default,
        bearer.put(PROJECT, Some(&current.etag), &json!({"mode": "observe"})),
    )
    .await;
    bearer.assert_error(&refused, StatusCode::CONFLICT, "scc_capability_unavailable");

    for (capabilities, options) in [
        (
            SccPolicyCapabilities {
                observe: false,
                ..FULL
            },
            json!({"mode": "observe"}),
        ),
        (
            SccPolicyCapabilities {
                bounded: false,
                ..FULL
            },
            json!({"mode": "bounded"}),
        ),
        (
            SccPolicyCapabilities {
                rpm_interface_v1: false,
                ..FULL
            },
            json!({"mode": "bounded", "equivalence": "rpm-interface-v1"}),
        ),
    ] {
        let reduced = api
            .replica(&config)
            .with_scc_policy_capabilities(capabilities)
            .router();
        for client in [bearer, ui] {
            let refused =
                SourceApi::send_to(&reduced, client.put(PROJECT, Some(&current.etag), &options))
                    .await;
            client.assert_error(&refused, StatusCode::CONFLICT, "scc_capability_unavailable");
        }
        assert_eq!(current, View::read(&api.send(bearer.get(PROJECT)).await));

        let active = bearer.replace(&api, &current, &options).await;
        for client in [bearer, ui] {
            let read = SourceApi::send_to(&reduced, client.get(PROJECT)).await;
            assert_eq!(active, View::read(&read));
            let retry =
                SourceApi::send_to(&reduced, client.put(PROJECT, Some(&active.etag), &options))
                    .await;
            assert_eq!(active, View::read(&retry));
        }
        let retreat =
            SourceApi::send_to(&reduced, ui.put(PROJECT, Some(&active.etag), &legacy)).await;
        current = View::read(&retreat);
        assert_eq!(current.body["explicit"], legacy);
        assert_eq!(current.body["effective"], legacy_effective);
        assert_ne!(current.etag, active.etag);
        assert_eq!(current, View::read(&api.send(bearer.get(PROJECT)).await));
    }

    let id = project_id(&api).await;
    assert_eq!(audit(&api, id).await.len(), 6);
    assert_events(&api, id, &[1, 2, 3, 4, 5, 6]).await;
    api.close().await;
}

#[tokio::test]
async fn deployment_evidence_controls_activation_and_revocation_across_entries() {
    let evidence_dir = tempfile::tempdir().expect("SCC evidence directory");
    let path = evidence_dir.path().join("capabilities.json");
    let api = SourceApi::configured(None, |api, _| {
        api.with_scc_policy_capabilities_file(Some(path.clone()))
    })
    .await;
    seed_project(&api).await;
    let maintainer = Browser::login(&api, ALICE).await;
    let reader = Browser::login(&api, BOB).await;
    let bearer = Client::Bearer(ALICE);
    let ui = Client::Ui(&maintainer);
    let clients = [bearer, ui];
    let id = project_id(&api).await;
    let original_meta = read_meta(&api).await;
    let original_projects = projects_snapshot(&api).await;
    let original_other_events = other_events(&api).await;
    let initial = View::read(&api.send(ui.get(PROJECT)).await);
    let empty = json!({});
    let default = defaults();
    initial.assert_policy(0, 0, &empty, &default);

    let observe = json!({"mode": "observe"});
    let bounded = json!({"mode": "bounded", "equivalence": "meta"});
    let activation = [&observe, &bounded];
    assert_unavailable(&api, clients, &initial, &activation).await;
    fs::write(&path, b"{").expect("write damaged SCC evidence");
    assert_unavailable(&api, clients, &initial, &activation).await;

    // All subsequent requests hit the same application; changing the file must
    // affect activation without a restart or a second policy-capabilities setter.
    let complete = deployment_evidence();
    let mut expired = complete.clone();
    expired["issued_at"] = json!(1);
    expired["expires_at"] = json!(2);
    let mut mixed_deployments = complete.clone();
    mixed_deployments["schedulers"]["reports"][1]["deployment"] = json!("previous-deployment");
    let mut mixed_schedulers = complete.clone();
    mixed_schedulers["schedulers"]["reports"][1]["evidence"]["observe"] = json!(false);
    let mut unexpected_scheduler = complete.clone();
    unexpected_scheduler["schedulers"]["reports"][1]["id"] = json!("unknown-scheduler");
    let mut unknown_role = complete.clone();
    unknown_role["unclassified_role"] = json!({"expected": ["unknown"], "reports": []});
    for rejected in [
        expired,
        mixed_deployments,
        mixed_schedulers,
        unexpected_scheduler,
        unknown_role,
    ] {
        write_evidence(&path, &rejected);
        assert_unavailable(&api, clients, &initial, &activation).await;
    }
    assert!(audit(&api, id).await.is_empty());
    assert_events(&api, id, &[]).await;

    let isolation_roles = [
        "repository_shards",
        "dispatchers",
        "publishers",
        "other_isolation",
    ];
    let mut observe_only = complete.clone();
    let evidence = observe_only.as_object_mut().expect("SCC evidence object");
    for role in isolation_roles {
        evidence.remove(role);
    }
    write_evidence(&path, &observe_only);
    assert_unavailable(&api, clients, &initial, &[&bounded]).await;
    let observed = bearer.replace(&api, &initial, &observe).await;
    let mut effective = default.clone();
    effective["mode"] = json!("observe");
    observed.assert_policy(1, 1, &observe, &effective);
    assert_ne!(observed.etag, initial.etag);
    assert_eq!(observed, View::read(&api.send(ui.get(PROJECT)).await));

    let mut mixed_bounded = complete.clone();
    mixed_bounded["schedulers"]["reports"][1]["evidence"]["bounded"] = json!(false);
    write_evidence(&path, &mixed_bounded);
    assert_unavailable(&api, clients, &observed, &[&bounded]).await;
    for headers in [json!([]), json!(["0"]), json!(["1", "1"])] {
        let mut invalid_shard = complete.clone();
        let shard = &mut invalid_shard["repository_shards"]["reports"][0]["evidence"];
        shard["scheduler_headers"] = headers;
        write_evidence(&path, &invalid_shard);
        assert_unavailable(&api, clients, &observed, &[&bounded]).await;
    }
    for role in isolation_roles {
        let mut incomplete = complete.clone();
        incomplete
            .as_object_mut()
            .expect("SCC evidence object")
            .remove(role);
        write_evidence(&path, &incomplete);
        assert_unavailable(&api, clients, &observed, &[&bounded]).await;
    }
    let mut incomplete_extra = complete.clone();
    incomplete_extra["other_isolation"]["expected"] = json!(["extra-worker"]);
    write_evidence(&path, &incomplete_extra);
    assert_unavailable(&api, clients, &observed, &[&bounded]).await;

    write_evidence(&path, &complete);
    let bounded_rpm = json!({"mode": "bounded", "equivalence": "rpm-interface-v1"});
    let observe_rpm = json!({"mode": "observe", "equivalence": "rpm-interface-v1"});
    assert_unavailable(&api, clients, &observed, &[&bounded_rpm, &observe_rpm]).await;
    let active = ui.replace(&api, &observed, &bounded).await;
    effective["mode"] = json!("bounded");
    active.assert_policy(2, 2, &bounded, &effective);
    assert_ne!(active.etag, observed.etag);
    assert_eq!(active, View::read(&api.send(bearer.get(PROJECT)).await));
    let active_audit = [
        (1, "alice".to_owned(), empty.clone(), observe.clone()),
        (2, "alice".to_owned(), observe.clone(), bounded.clone()),
    ];
    assert_eq!(audit(&api, id).await, active_audit);
    assert_events(&api, id, &[1, 2]).await;

    fs::remove_file(&path).expect("revoke SCC deployment evidence");
    let bounded_edit = json!({"mode": "bounded", "max_waves": 1, "equivalence": "meta"});
    for client in clients {
        assert_eq!(active, View::read(&api.send(client.get(PROJECT)).await));
        assert_eq!(active, client.replace(&api, &active, &bounded).await);
        client.assert_error(
            &api.send(client.put(PROJECT, Some(&observed.etag), &bounded_edit))
                .await,
            StatusCode::PRECONDITION_FAILED,
            "scc_policy_conflict",
        );
        client.assert_error(
            &api.send(client.put(PROJECT, None, &bounded_edit)).await,
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
        );
    }
    for client in [Client::Bearer(BOB), Client::Ui(&reader)] {
        client.assert_error(
            &api.send(client.put(PROJECT, Some(&observed.etag), &bounded_edit))
                .await,
            StatusCode::FORBIDDEN,
            "update_project_not_authorized",
        );
    }
    let without_csrf = Client::UiWithoutCsrf(&maintainer);
    without_csrf.assert_error(
        &api.send(without_csrf.put(PROJECT, Some(&observed.etag), &bounded_edit))
            .await,
        StatusCode::FORBIDDEN,
        "csrf_failed",
    );
    assert_unavailable(&api, clients, &active, &[&bounded_edit]).await;
    assert_eq!(audit(&api, id).await, active_audit);
    assert_events(&api, id, &[1, 2]).await;

    let legacy = json!({"mode": "legacy"});
    let rolled_back = bearer.replace(&api, &active, &legacy).await;
    rolled_back.assert_policy(3, 3, &legacy, &default);
    assert_ne!(rolled_back.etag, active.etag);
    assert_eq!(rolled_back, View::read(&api.send(ui.get(PROJECT)).await));
    let reset = ui.replace(&api, &rolled_back, &empty).await;
    reset.assert_policy(4, 3, &empty, &default);
    assert_ne!(reset.etag, rolled_back.etag);
    assert_unavailable(&api, clients, &reset, &activation).await;
    let [observe_entry, bounded_entry] = active_audit;
    assert_eq!(
        audit(&api, id).await,
        [
            observe_entry,
            bounded_entry,
            (3, "alice".to_owned(), bounded, legacy.clone()),
            (4, "alice".to_owned(), legacy, empty),
        ]
    );
    assert_events(&api, id, &[1, 2, 3]).await;
    assert_eq!(original_other_events, other_events(&api).await);
    assert_eq!(original_projects, projects_snapshot(&api).await);
    assert_eq!(original_meta, read_meta(&api).await);
    api.close().await;
}

#[tokio::test]
async fn policy_conceals_private_projects_and_requires_write_permission_and_csrf() {
    let api = fixture().await;
    let maintainer = Browser::login(&api, ALICE).await;
    let reader = Browser::login(&api, BOB).await;
    let administrator = Browser::login(&api, ADMIN).await;
    let options = json!({"mode": "observe"});
    let empty = json!({});

    set_meta(
        &api,
        "Private",
        "<project><access><disable/></access></project>",
    )
    .await;
    set_meta(
        &api,
        "Locked",
        r#"<project><person userid="alice" role="maintainer"/><lock><enable/></lock></project>"#,
    )
    .await;
    let admin = Client::Bearer(ADMIN);
    let private_default = View::read(&api.send(admin.get("Private")).await);
    let private = View::read(
        &api.send(admin.put("Private", Some(&private_default.etag), &options))
            .await,
    );
    assert_eq!(private.body["explicit"], options);

    for client in [Client::Bearer(BOB), Client::Ui(&reader)] {
        for (hidden, absent) in [
            (client.get("Private"), client.get("Missing")),
            (
                client.put("Private", Some(&private.etag), &empty),
                client.put("Missing", Some(&private.etag), &empty),
            ),
        ] {
            let hidden = api.send(hidden).await;
            let absent = api.send(absent).await;
            for response in [&hidden, &absent] {
                client.assert_error(response, StatusCode::NOT_FOUND, "unknown_project");
            }
            assert_eq!(hidden.text().replace("Private", "Missing"), absent.text());
        }

        let visible = View::read(&api.send(client.get(PROJECT)).await);
        visible.assert_policy(0, 0, &empty, &defaults());
        client.assert_error(
            &api.send(client.put(PROJECT, Some(&visible.etag), &options))
                .await,
            StatusCode::FORBIDDEN,
            "update_project_not_authorized",
        );
    }

    for client in [
        admin,
        Client::Bearer(ALICE),
        Client::Ui(&administrator),
        Client::Ui(&maintainer),
    ] {
        let locked = View::read(&api.send(client.get("Locked")).await);
        client.assert_error(
            &api.send(client.put("Locked", Some(&locked.etag), &options))
                .await,
            StatusCode::FORBIDDEN,
            "update_project_not_authorized",
        );
        assert_eq!(locked, View::read(&api.send(client.get("Locked")).await));
    }

    let without_csrf = Client::UiWithoutCsrf(&maintainer);
    let visible = View::read(&api.send(without_csrf.get(PROJECT)).await);
    without_csrf.assert_error(
        &api.send(without_csrf.put(PROJECT, Some(&visible.etag), &options))
            .await,
        StatusCode::FORBIDDEN,
        "csrf_failed",
    );
    assert_eq!(visible, View::read(&api.send(admin.get(PROJECT)).await));
    assert_eq!(private, View::read(&api.send(admin.get("Private")).await));
    api.close().await;
}

#[tokio::test]
async fn concurrent_first_writes_across_entries_commit_exactly_one_policy() {
    let api = fixture().await;
    let browser = Browser::login(&api, ADMIN).await;
    let bearer = Client::Bearer(ALICE);
    let ui = Client::Ui(&browser);
    let initial = View::read(&api.send(bearer.get(PROJECT)).await);
    assert_eq!(initial, View::read(&api.send(ui.get(PROJECT)).await));
    let observe = json!({"mode": "observe"});
    let bounded = json!({"mode": "bounded"});
    let barrier = Barrier::new(2);
    let send = |request| {
        let (api, barrier) = (&api, &barrier);
        async move {
            barrier.wait().await;
            api.send(request).await
        }
    };
    let (first, second) = tokio::join!(
        send(bearer.put(PROJECT, Some(&initial.etag), &observe)),
        send(ui.put(PROJECT, Some(&initial.etag), &bounded)),
    );
    let (winner, explicit, actor) = match (first.status, second.status) {
        (StatusCode::OK, StatusCode::PRECONDITION_FAILED) => {
            ui.assert_error(
                &second,
                StatusCode::PRECONDITION_FAILED,
                "scc_policy_conflict",
            );
            (View::read(&first), observe, "alice")
        }
        (StatusCode::PRECONDITION_FAILED, StatusCode::OK) => {
            bearer.assert_error(
                &first,
                StatusCode::PRECONDITION_FAILED,
                "scc_policy_conflict",
            );
            (View::read(&second), bounded, "admin")
        }
        statuses => panic!(
            "expected one winner, got {statuses:?}: {} / {}",
            first.text(),
            second.text()
        ),
    };
    let mut effective = defaults();
    effective["mode"] = explicit["mode"].clone();
    winner.assert_policy(1, 1, &explicit, &effective);
    assert_ne!(winner.etag, initial.etag);
    assert_eq!(winner, View::read(&api.send(bearer.get(PROJECT)).await));
    assert_eq!(winner, View::read(&api.send(ui.get(PROJECT)).await));

    let id = project_id(&api).await;
    assert_eq!(
        audit(&api, id).await,
        [(1, actor.to_owned(), json!({}), explicit)]
    );
    assert_events(&api, id, &[1]).await;
    api.close().await;
}
