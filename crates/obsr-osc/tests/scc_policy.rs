use std::{fs, process::Output};

use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command;
use wiremock::{
    Mock, MockBuilder, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path},
};

const PROJECT: &str = "home:policy";
const PATH: &str = "/obsr/v1/projects/home:policy/scc-policy";
const TOKEN: &str = "test-scc-access-token";
const ETAG: &str = "\"opaque-policy-first\"";
const NEXT_ETAG: &str = "\"opaque-policy-second\"";
const EDGE: &str = r#"[{"target":"home:policy/standard/x86_64","producer":"lib:runtime","binary":"libdemo1","consumer":"client"}]"#;

struct Fixture {
    server: MockServer,
    dir: TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("temporary working directory");
        let url = server.uri();
        fs::write(
            dir.path().join("oscrc"),
            format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
        )
        .expect("write oscrc");
        Self { server, dir }
    }

    async fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_osc"))
            .env_clear()
            .env("HOME", self.dir.path())
            .env("OSC_CONFIG", self.dir.path().join("oscrc"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("OSC_ACCESS_TOKEN", TOKEN)
            .current_dir(self.dir.path())
            .arg("scc-policy")
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .expect("run osc scc-policy")
    }

    async fn get(&self, response: ResponseTemplate) {
        exchange("GET")
            .respond_with(response)
            .expect(1)
            .mount(&self.server)
            .await;
    }

    async fn put(&self, body: &Value, response: ResponseTemplate) {
        exchange("PUT")
            .and(header("content-type", "application/json"))
            .and(header("if-match", ETAG))
            .and(body_json(body))
            .respond_with(response)
            .expect(1)
            .mount(&self.server)
            .await;
    }

    async fn requests(&self, expected: &[&str]) {
        let history = self
            .server
            .received_requests()
            .await
            .expect("request history");
        let methods: Vec<_> = history
            .iter()
            .map(|request| request.method.as_str())
            .collect();
        assert_eq!(methods, expected);
        assert!(history.iter().all(|request| request.url.path() == PATH));
    }
}

fn exchange(verb: &str) -> MockBuilder {
    Mock::given(method(verb))
        .and(path(PATH))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header("accept", "application/json"))
}

fn document(revision: i64, explicit: Value) -> Value {
    let mut effective = json!({
        "mode": "legacy",
        "max_waves": 2,
        "on_limit": "held",
        "equivalence": "meta",
        "scope": "internal",
        "internal_edges": [],
        "downstream_edges": [],
        "required_local_producers": [],
    });
    effective
        .as_object_mut()
        .expect("effective policy object")
        .extend(
            explicit
                .as_object()
                .expect("explicit policy object")
                .clone(),
        );
    json!({"revision": revision, "effective_revision": revision, "explicit": explicit, "effective": effective})
}

fn response(document: &Value, etag: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(document)
        .insert_header("etag", etag)
}

fn error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .set_body_raw(
            format!(r#"<status code="{code}"><summary>Policy request rejected</summary></status>"#),
            "application/xml; charset=utf-8",
        )
        .insert_header("x-opensuse-errorcode", code)
}

fn stdout(output: &Output) -> &str {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::str::from_utf8(&output.stdout).expect("UTF-8 stdout")
}

fn assert_json(output: &Output, mut expected: Value, etag: &str) {
    expected["etag"] = json!(etag);
    let actual: Value = serde_json::from_str(stdout(output)).expect("single JSON object");
    assert_eq!(actual, expected);
}

fn diagnostic(output: &Output, expected: &str) {
    assert!(!output.status.success(), "unexpected success");
    assert!(output.stdout.is_empty(), "diagnostic leaked to stdout");
    let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 stderr");
    assert!(stderr.to_ascii_lowercase().contains(expected), "{stderr}");
}

#[tokio::test]
async fn set_help_explains_array_replacement_and_conditional_writes() {
    let fixture = Fixture::new().await;
    let output = fixture.run(&["set", "--help"]).await;
    let help = stdout(&output);
    for term in [
        "--if-match",
        "--internal-edges",
        "--downstream-edges",
        "--required-local-producers",
        "'[]'",
        "PROJECT/REPO/ARCH",
        "\"producer\"",
        "\"binary\"",
        "\"consumer\"",
    ] {
        assert!(help.contains(term), "missing {term} in help:\n{help}");
    }
    fixture.requests(&[]).await;
}

#[tokio::test]
async fn shows_server_policy_in_json_and_named_human_fields() {
    let fixture = Fixture::new().await;
    let mut policy = document(9, json!({"mode": "observe"}));
    policy["effective_revision"] = json!(4);
    exchange("GET")
        .respond_with(response(&policy, ETAG))
        .expect(2)
        .mount(&fixture.server)
        .await;
    assert_json(
        &fixture.run(&["show", PROJECT, "--json"]).await,
        policy,
        ETAG,
    );
    let output = fixture.run(&["show", PROJECT]).await;
    let display = stdout(&output).to_ascii_lowercase();
    for term in ["explicit", "effective", "revision", "etag", "observe", ETAG] {
        assert!(display.contains(term), "{display}");
    }
    fixture.requests(&["GET", "GET"]).await;
}

#[tokio::test]
async fn set_merges_only_explicit_fields_and_independently_replaces_arrays() {
    let fixture = Fixture::new().await;
    let edges: Value = serde_json::from_str(EDGE).expect("edge array");
    let seeds = json!([{"target": "home:policy/standard/x86_64", "producer": "lib:runtime"}]);
    let before = document(
        3,
        json!({
            "mode": "observe",
            "scope": "internal-and-downstream",
            "internal_edges": edges,
            "downstream_edges": edges,
        }),
    );
    let explicit = json!({
        "mode": "observe",
        "scope": "internal-and-downstream",
        "max_waves": 16,
        "internal_edges": [],
        "downstream_edges": edges,
        "required_local_producers": seeds,
    });
    let after = document(4, explicit);
    fixture.get(response(&before, ETAG)).await;
    fixture
        .put(&after["explicit"], response(&after, NEXT_ETAG))
        .await;
    let output = fixture
        .run(&[
            "set",
            PROJECT,
            "--max-waves",
            "16",
            "--internal-edges",
            "[]",
            "--required-local-producers",
            &seeds.to_string(),
            "--if-match",
            ETAG,
            "--json",
        ])
        .await;
    assert_json(&output, after, NEXT_ETAG);
    fixture.requests(&["GET", "PUT"]).await;
}

#[tokio::test]
async fn reset_replaces_with_empty_object_and_reports_the_new_policy() {
    let fixture = Fixture::new().await;
    let initial = document(2, json!({"mode": "bounded", "max_waves": 1}));
    let reset = document(3, json!({}));
    fixture.get(response(&initial, ETAG)).await;
    fixture.put(&json!({}), response(&reset, NEXT_ETAG)).await;
    assert_json(
        &fixture.run(&["reset", PROJECT, "--json"]).await,
        reset,
        NEXT_ETAG,
    );
    fixture.requests(&["GET", "PUT"]).await;
}

#[tokio::test]
async fn preconditions_prevent_stale_or_unguarded_writes() {
    let policy = document(1, json!({}));
    for tag in [
        None,
        Some("W/\"weak\""),
        Some("*"),
        Some("\"first\", \"second\""),
    ] {
        let fixture = Fixture::new().await;
        let wire = ResponseTemplate::new(200).set_body_json(&policy);
        fixture
            .get(match tag {
                Some(tag) => wire.insert_header("etag", tag),
                None => wire,
            })
            .await;
        diagnostic(&fixture.run(&["reset", PROJECT, "--json"]).await, "etag");
        fixture.requests(&["GET"]).await;
    }
    for operation in ["set", "reset"] {
        let fixture = Fixture::new().await;
        fixture.get(response(&policy, NEXT_ETAG)).await;
        let mut args = vec![operation, PROJECT, "--if-match", ETAG, "--json"];
        if operation == "set" {
            args.extend(["--max-waves", "1"]);
        }
        diagnostic(&fixture.run(&args).await, "show");
        fixture.requests(&["GET"]).await;
    }
    for (status, code) in [(412, "scc_policy_conflict"), (428, "precondition_required")] {
        let fixture = Fixture::new().await;
        fixture.get(response(&policy, ETAG)).await;
        fixture
            .put(&json!({"max_waves": 1}), error(status, code))
            .await;
        diagnostic(
            &fixture
                .run(&["set", PROJECT, "--max-waves", "1", "--json"])
                .await,
            "show",
        );
        fixture.requests(&["GET", "PUT"]).await;
    }
}

#[tokio::test]
async fn cannot_write_back_a_document_that_the_client_does_not_understand() {
    for body in [
        document(1, json!({"future_option": true})).to_string(),
        r#"{"revision":1,"effective_revision":1,"explicit":{},"effective":null}"#.to_owned(),
    ] {
        let fixture = Fixture::new().await;
        fixture
            .get(
                ResponseTemplate::new(200)
                    .set_body_raw(body, "application/json")
                    .insert_header("etag", ETAG),
            )
            .await;
        diagnostic(
            &fixture
                .run(&["set", PROJECT, "--mode", "legacy", "--json"])
                .await,
            "policy",
        );
        fixture.requests(&["GET"]).await;
    }
}

#[tokio::test]
async fn rejects_invalid_edits_without_sending_a_replacement() {
    let fixture = Fixture::new().await;
    for options in [
        &[][..],
        &["--max-waves", "0"],
        &["--max-waves", "17"],
        &["--internal-edges", "{}"],
    ] {
        let mut args = vec!["set", PROJECT, "--json"];
        args.extend_from_slice(options);
        let output = fixture.run(&args).await;
        assert!(!output.status.success(), "{options:?}");
        assert!(output.stdout.is_empty(), "{options:?}");
        assert!(!output.stderr.is_empty(), "{options:?}");
    }
    fixture.requests(&[]).await;

    for (flag, selector) in [
        ("--internal-edges", EDGE.replace("home:policy/", "other/")),
        ("--internal-edges", EDGE.replace("standard", "*")),
        ("--downstream-edges", EDGE.to_owned()),
    ] {
        let fixture = Fixture::new().await;
        Mock::given(method("GET"))
            .and(path(PATH))
            .respond_with(response(&document(0, json!({})), ETAG))
            .mount(&fixture.server)
            .await;
        let output = fixture
            .run(&["set", PROJECT, flag, &selector, "--json"])
            .await;
        assert!(!output.status.success(), "{selector}");
        assert!(output.stdout.is_empty(), "{selector}");
        assert!(!output.stderr.is_empty(), "{selector}");
        let history = fixture
            .server
            .received_requests()
            .await
            .expect("request history");
        assert!(history.len() <= 1);
        assert!(
            history
                .iter()
                .all(|request| request.method.as_str() == "GET" && request.url.path() == PATH)
        );
    }
}

#[tokio::test]
async fn preserves_api_errors_and_never_falls_back_to_upstream_xml_endpoints() {
    for (wire, expected) in [
        (error(401, "authentication_required"), "auth"),
        (error(404, "unknown_project"), "unknown_project"),
        (ResponseTemplate::new(404), "support"),
        (ResponseTemplate::new(405), "support"),
        (ResponseTemplate::new(501), "support"),
    ] {
        let fixture = Fixture::new().await;
        fixture.get(wire).await;
        diagnostic(&fixture.run(&["show", PROJECT, "--json"]).await, expected);
        fixture.requests(&["GET"]).await;
    }
    for (status, code, expected) in [
        (400, "invalid_scc_policy", "invalid scc policy"),
        (403, "update_project_not_authorized", "permission denied"),
        (
            409,
            "scc_capability_unavailable",
            "scc_capability_unavailable",
        ),
    ] {
        let fixture = Fixture::new().await;
        fixture.get(response(&document(0, json!({})), ETAG)).await;
        fixture
            .put(&json!({"mode": "bounded"}), error(status, code))
            .await;
        diagnostic(
            &fixture
                .run(&["set", PROJECT, "--mode", "bounded", "--json"])
                .await,
            expected,
        );
        fixture.requests(&["GET", "PUT"]).await;
    }
}
