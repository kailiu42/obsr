use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::extract::{Path as RoutePath, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SUITE: &str = r#"
id = "smoke/example"
description = "Exercise recording with a captured revision"

[[setup]]
kind = "http"
name = "setup"
identity = "member"
request = { method = "PUT", path = "/setup" }
expect = { status = 204 }
body = { kind = "ignore" }

[[steps]]
kind = "http"
name = "revision"
identity = "member"
request = { method = "GET", path = "/revision" }
expect = { status = 200 }
body = { kind = "xml", mask = ["/revision/@time", "/revision/@rev"] }
capture = { rev = "/revision/@rev" }

[[steps]]
kind = "http"
name = "source"
identity = "member"
request = { method = "GET", path = "/file/{{rev}}" }
expect = { status = 200 }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "log"
identity = "member"
request = { method = "GET", path = "/log" }
expect = { status = 200 }
body = { kind = "text" }
headers = ["x-log"]

[[steps]]
kind = "http"
name = "large"
identity = "member"
request = { method = "GET", path = "/large" }
expect = { status = 200 }
body = { kind = "bytes" }

[[teardown]]
kind = "http"
name = "teardown"
identity = "member"
request = { method = "DELETE", path = "/teardown" }
expect = { status = 204 }
body = { kind = "ignore" }
"#;

const ALLOWANCES: &str = r#"
[[differences]]
scenario = "smoke/example"
step = "source"
selector = "/file/title"
reason = "fixture displays a target-specific title"
ref = "test-1"

[[differences]]
scenario = "smoke/example"
step = "source"
selector = "/file/@srcmd5"
reason = "must not waive checksum drift"
ref = "test-2"
"#;

#[derive(Clone)]
struct Endpoint {
    bearer: bool,
    worker_code: Option<&'static str>,
    token_requests: Arc<AtomicUsize>,
    setups: Arc<AtomicUsize>,
    teardowns: Arc<AtomicUsize>,
}

impl Endpoint {
    fn new(bearer: bool) -> Self {
        Self {
            bearer,
            worker_code: None,
            token_requests: Arc::new(AtomicUsize::new(0)),
            setups: Arc::new(AtomicUsize::new(0)),
            teardowns: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let expected = if self.bearer {
            "Bearer opaque-replay-token"
        } else {
            "Basic bWVtYmVyOmJhc2ljLXBhc3N3b3Jk"
        };
        headers
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value == expected)
    }
}

async fn oauth(State(endpoint): State<Endpoint>, body: String) -> Response {
    if ![
        "grant_type=client_credentials",
        "client_id=runner",
        "client_secret=oauth-secret",
    ]
    .into_iter()
    .all(|field| body.split('&').any(|pair| pair == field))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    endpoint.token_requests.fetch_add(1, Ordering::Relaxed);
    axum::Json(
        json!({"access_token": "opaque-replay-token", "token_type": "Bearer", "expires_in": 3600}),
    )
    .into_response()
}

async fn serve(
    State(endpoint): State<Endpoint>,
    RoutePath(resource): RoutePath<String>,
    req: Request,
) -> Response {
    if let Some(code) = endpoint.worker_code
        && resource == "worker"
    {
        let (status, body) = if endpoint.authorized(req.headers()) {
            (
                StatusCode::BAD_REQUEST,
                format!(
                    r#"<status code="{code}"><summary>Unsupported: checkconstraints</summary></status>"#
                ),
            )
        } else {
            (
                StatusCode::UNAUTHORIZED,
                r#"<status code="authentication_required"><summary>Authentication Required</summary></status>"#.to_owned(),
            )
        };
        return (status, [(header::CONTENT_TYPE, "application/xml")], body).into_response();
    }
    if !endpoint.authorized(req.headers()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if endpoint.worker_code.is_some()
        && resource.starts_with("source/home:alice:compat-checkconstraints")
    {
        return StatusCode::OK.into_response();
    }
    if let Some(case) = resource.strip_prefix("phase-status/") {
        return phase_status_response(case, endpoint.bearer);
    }
    let xml = |body: &str| {
        (
            [
                (header::CONTENT_TYPE, "application/xml"),
                (header::SET_COOKIE, "oracle_session=private"),
            ],
            body.to_owned(),
        )
            .into_response()
    };
    match resource.as_str() {
        "status/workerstatus" => {
            let body = include_str!("../recordings/upstream/p1/breaking/011-workers.body.xml");
            if endpoint.bearer {
                let without_runner = body
                    .lines()
                    .filter(|line| {
                        !line.contains("type=\"service\"")
                            && !line.contains("type=\"servicedispatch\"")
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                xml(&without_runner)
            } else {
                xml(body)
            }
        }
        "dirty" => xml(r#"<result dirty="true"/>"#),
        "poll" if endpoint.setups.fetch_add(1, Ordering::Relaxed) < 2 => {
            xml(r#"<result dirty="true"/>"#)
        }
        "poll" => xml(r#"<result code="done"/>"#),
        "auth" if endpoint.bearer => (StatusCode::UNAUTHORIZED, xml("<status/>")).into_response(),
        "auth" => xml("<status/>"),
        "dep" if endpoint.bearer => xml(r#"<bdep hdrmd5="b"/>"#),
        "dep" => xml(r#"<bdep hdrmd5="a"/>"#),
        "linked" if endpoint.bearer => {
            xml(r#"<directory srcmd5="changed"><linkinfo/><entry md5="changed"/></directory>"#)
        }
        "linked" => xml(
            r#"<directory srcmd5="source"><linkinfo lsrcmd5="local"/><entry md5="file"/></directory>"#,
        ),
        "setup" => {
            endpoint.setups.fetch_add(1, Ordering::Relaxed);
            StatusCode::NO_CONTENT.into_response()
        }
        "teardown" => {
            endpoint.teardowns.fetch_add(1, Ordering::Relaxed);
            StatusCode::NO_CONTENT.into_response()
        }
        "revision" if endpoint.bearer => {
            xml(r#"<revision time="2" rev="456" user="robot" note="membership"/>"#)
        }
        "revision" => {
            xml(r#"<revision rev="123" time="1" user="member" note="membership"></revision>"#)
        }
        "shared-prose" => xml(
            "<status><summary>robot rights are required to modify this package</summary></status>",
        ),
        "identity-login" if endpoint.bearer => xml(r#"<revision user="robot"/>"#),
        "identity-login" => xml(r#"<revision user="member"/>"#),
        "changed-prose" if endpoint.bearer => xml(
            "<status><summary>robot rights are required to delete this package</summary></status>",
        ),
        "changed-prose" => xml(
            "<status><summary>member rights are required to modify this package</summary></status>",
        ),
        "file/123" if !endpoint.bearer => xml(r#"<file srcmd5="a"><title>oracle</title></file>"#),
        "file/456" if endpoint.bearer && endpoint.setups.load(Ordering::Relaxed) == 1 => {
            xml(r#"<file srcmd5="b"><title>candidate</title></file>"#)
        }
        "file/456" if endpoint.bearer => xml(r#"<file srcmd5="a"><title>candidate</title></file>"#),
        "log" if endpoint.bearer => (
            StatusCode::ACCEPTED,
            [("x-log", "2"), ("content-type", "application/x-log")],
            "build failed\n",
        )
            .into_response(),
        "log" => (
            StatusCode::OK,
            [
                ("x-log", "1"),
                ("content-type", "text/plain; charset=utf-8"),
            ],
            "build passed\n",
        )
            .into_response(),
        "archive" | "archive-order" | "archive-checksum" => (
            [(header::CONTENT_TYPE, "application/x-cpio")],
            cpio_body(&resource, endpoint.bearer),
        )
            .into_response(),
        "large" => {
            vec![if endpoint.bearer { b'b' } else { b'a' }; 8 * 1024 * 1024 + 1].into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

const PHASE_SECRET: &str = "phase_secret_sentinel";

fn phase_status_response(case: &str, fail: bool) -> Response {
    if !fail {
        return StatusCode::NO_CONTENT.into_response();
    }
    let (media_type, body) = match case {
        "xml" => (
            "application/xml",
            format!(
                r#"<status code="abcdefghijklmnopqrstuvwxyz0123456789_abcdefghijk"><summary>{PHASE_SECRET}</summary></status>"#
            ),
        ),
        "html" => (
            "text/html",
            format!(
                "<!DOCTYPE html><html><h1>ActiveRecord::InvalidForeignKey in SourceController</h1><pre>DELETE FROM {PHASE_SECRET}</pre></html>"
            ),
        ),
        "deadlock" => (
            "text/plain",
            format!("ActiveRecord::Deadlocked: DELETE FROM {PHASE_SECRET}"),
        ),
        "lock-timeout" => (
            "text/plain",
            format!("(ActiveRecord::LockWaitTimeout) DELETE FROM {PHASE_SECRET}"),
        ),
        "nested" => (
            "application/xml",
            format!(r#"<error><status code="{PHASE_SECRET}"/></error>"#),
        ),
        "namespace" => (
            "application/xml",
            format!(r#"<status xmlns="urn:fixture" code="{PHASE_SECRET}"/>"#),
        ),
        "attribute-namespace" => (
            "application/xml",
            format!(r#"<status xmlns:err="urn:fixture" err:code="{PHASE_SECRET}"/>"#),
        ),
        "empty" => ("application/xml", r#"<status code=""/>"#.to_owned()),
        "invalid" => (
            "application/xml",
            format!(r#"<status code="{PHASE_SECRET}!"/>"#),
        ),
        "long" => (
            "application/xml",
            format!(r#"<status code="{PHASE_SECRET}_abcdefghijklmnopqrstuvwxyza"/>"#),
        ),
        "bare-token" => (
            "text/plain",
            format!("{PHASE_SECRET}_abcdefghijklmnopqrstuvwxyz"),
        ),
        "unknown" => (
            "text/plain",
            format!(
                "Unexpected ActiveRecord::InvalidForeignKeyExtra, NotActiveRecord::Deadlocked, and Other::ActiveRecord::LockWaitTimeout: {PHASE_SECRET}"
            ),
        ),
        "malformed" => (
            "application/xml",
            format!(r#"<status code="{PHASE_SECRET}"></{PHASE_SECRET}>"#),
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CONTENT_TYPE, media_type)],
        body,
    )
        .into_response()
}

fn cpio_body(resource: &str, candidate: bool) -> Vec<u8> {
    let mut members = [
        ("alt-b.rpm", &b"abc"[..]),
        ("libc.rpm", &b"def"[..]),
        (".errors", &b"missing\n"[..]),
        ("TRAILER!!!", &b""[..]),
    ];
    if candidate {
        if resource == "archive-order" {
            members.swap(0, 1);
        } else if resource == "archive-checksum" {
            members[2].1 = b"invalid\n";
        }
    }
    let mut archive = Vec::new();
    let mtime = u32::from(candidate);
    for (name, contents) in members {
        let size = contents.len();
        let name_size = name.len() + 1;
        write!(
            archive,
            "07070100000000000081a4000000000000000000000001{mtime:08x}{size:08x}00000000000000000000000000000000{name_size:08x}00000000{name}\0",
        )
        .expect("writing to a Vec cannot fail");
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}

async fn spawn(endpoint: &Endpoint) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = Router::new()
        .route("/token", post(oauth))
        .route("/{*resource}", any(serve))
        .with_state(endpoint.clone());
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("loopback test server");
    });
    Ok(format!("http://{address}"))
}

fn cli(root: &Path, args: &[&str], code: i32) -> Result<Output> {
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .current_dir(root)
        .args(["--root", ".", "--report-dir", "report"])
        .args(args)
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()?;
    ensure!(
        output.status.code() == Some(code),
        "{args:?} returned {}:\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

fn make_config(root: &Path, basic: &str, bearer: &str) -> Result<PathBuf> {
    let scenarios = root.join("scenarios/smoke");
    fs::create_dir_all(&scenarios)?;
    fs::create_dir(root.join("targets"))?;
    fs::create_dir_all(root.join("upstream/api"))?;
    fs::write(root.join("schema-catalog.toml"), "[schemas]\n")?;
    fs::write(root.join("known-differences.toml"), ALLOWANCES)?;
    fs::write(root.join("oauth-secret"), "oauth-secret\n")?;
    fs::write(scenarios.join("example.toml"), SUITE)?;
    fs::write(
        root.join("targets/basic.toml"),
        format!(
            r#"
base_url = "{basic}"
[identities.member]
auth = "basic"
login = "member"
password = "basic-password"
"#
        ),
    )?;
    fs::write(
        root.join("targets/bearer.toml"),
        format!(
            r#"
base_url = "{bearer}"
[identities.member]
auth = "client-credentials"
login = "robot"
token_url = "{bearer}/token"
client_id = "runner"
client_secret_file = "../oauth-secret"
"#
        ),
    )?;
    Ok(root.join("recordings/smoke/example"))
}

fn assert_no_credentials(text: &[u8]) {
    let text = String::from_utf8_lossy(text).to_ascii_lowercase();
    for secret in [
        "authorization",
        "set-cookie",
        "oracle_session",
        "basic-password",
        "oauth-secret",
        "opaque-replay-token",
    ] {
        assert!(
            !text.contains(secret),
            "credentials or private header in output: {secret}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_loopback_stock_kind_replay_accepts_absent_runner_heartbeats() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let oracle = spawn(&Endpoint::new(false)).await?;
    let candidate = spawn(&Endpoint::new(true)).await?;
    make_config(root, &oracle, &candidate)?;
    let worker_step = include_str!("../scenarios/p1/breaking.toml")
        .split("[[steps]]")
        .find(|block| block.contains("name = \"workers\""))
        .context("missing workers scenario step")?
        .replace("identity = \"admin\"", "identity = \"member\"");
    fs::create_dir(root.join("scenarios/p1"))?;
    fs::write(
        root.join("scenarios/p1/breaking.toml"),
        format!("id = \"p1/breaking\"\n[[steps]]\n{worker_step}\ntimeout = 1\n"),
    )?;
    fs::write(
        root.join("known-differences-stock-kind.toml"),
        include_str!("../known-differences-stock-kind.toml"),
    )?;
    let target_file = root.join("targets/obsr-kind.toml");
    fs::copy(root.join("targets/bearer.toml"), &target_file)?;
    cli(
        root,
        &[
            "record",
            "--target",
            "basic",
            "--suite",
            "p1",
            "--out",
            "recordings",
        ],
        0,
    )?;
    let replay = |target, code| {
        cli(
            root,
            &[
                "replay",
                "--target",
                target,
                "--suite",
                "p1",
                "--recordings",
                "recordings",
            ],
            code,
        )
    };
    let allowed = String::from_utf8(replay("obsr-stock-kind", 0)?.stdout)?;
    assert!(
        allowed.contains("expected-diff") && allowed.contains("servicedispatch"),
        "{allowed}"
    );
    let strict = String::from_utf8(replay("obsr-kind", 2)?.stdout)?;
    assert!(strict.contains("polling timed out"), "{strict}");

    let config = fs::read_to_string(&target_file)?.replacen(&candidate, "https://example.test", 1);
    fs::write(target_file, config)?;
    let rejected = String::from_utf8(replay("obsr-stock-kind", 2)?.stderr)?;
    assert!(
        rejected.contains("requires a loopback port forward"),
        "{rejected}"
    );
    Ok(())
}

const PROBE: &str = r#"
id = "smoke/example"
[[steps]]
kind = "http"
name = "probe"
identity = "member"
request = { method = "GET", path = "/auth" }
expect = { status = 200 }
body = { kind = "xml" }
"#;

const BREAKING: &str = r#"
[[breaking]]
id = "B1"
title = "Authentication"
ref = "RFC-0001 §18"
covered_by = ["smoke/example/probe"]

[[differences]]
scenario = "smoke/example"
step = "probe"
kind = "status"
left = 200
right = 401
reason = "Bearer only"
ref = "B1"
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_exceptions_pending_and_oracle_drift() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let basic = spawn(&Endpoint::new(false)).await?;
    let bearer = spawn(&Endpoint::new(true)).await?;
    make_config(root, &basic, &bearer)?;
    fs::copy(
        root.join("targets/bearer.toml"),
        root.join("targets/upstream.toml"),
    )?;
    let scenario = root.join("scenarios/smoke/example.toml");
    let known = root.join("known-differences.toml");
    fs::write(&scenario, PROBE)?;
    let diff = |right, code| {
        cli(
            root,
            &[
                "diff", "--left", "basic", "--right", right, "--suite", "smoke",
            ],
            code,
        )
    };
    let status = || -> Result<Value> {
        let report: Value = serde_json::from_slice(&fs::read(root.join("report/report.json"))?)?;
        Ok(report["steps"][0]["status"].clone())
    };
    diff("bearer", 1)?;
    assert_eq!(status()?, "diff");
    fs::write(&known, BREAKING.replace("401", "403"))?;
    diff("bearer", 1)?;
    fs::write(&known, BREAKING)?;
    let output = diff("bearer", 0)?;
    assert_eq!(status()?, "expected-diff");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Authentication"));
    fs::write(&known, "")?;
    fs::write(
        &scenario,
        format!("pending = {{ refs = ['OBSR-27'], reason = 'build' }}\n{PROBE}"),
    )?;
    diff("bearer", 0)?;
    assert_eq!(status()?, "pending");
    let clean = diff("basic", 0)?;
    assert!(String::from_utf8_lossy(&clean.stdout).contains("remove pending"));
    diff("upstream", 1)?;
    assert_eq!(status()?, "diff");
    fs::write(&scenario, PROBE.replace("/auth", "/dep"))?;
    fs::write(
        &known,
        ALLOWANCES
            .replace("source", "probe")
            .replace("/file", "/bdep")
            .replace("srcmd5", "hdrmd5"),
    )?;
    diff("bearer", 1)?;
    assert_eq!(status()?, "checksum-mismatch");
    let scoped = format!(
        "{}\npending = {{ refs = ['OBSR-148'], reason = 'media type', only = 'diff', http = 200 }}",
        PROBE.replace("/auth", "/dep")
    );
    fs::write(&scenario, &scoped)?;
    diff("bearer", 1)?;
    assert_eq!(status()?, "checksum-mismatch");
    let auth = scoped.replace("/dep", "/auth");
    fs::write(&scenario, &auth)?;
    diff("bearer", 1)?;
    assert_eq!(status()?, "diff");
    fs::write(&scenario, auth.replace("http = 200", "http = 401"))?;
    diff("bearer", 0)?;
    assert_eq!(status()?, "pending");
    let linked = format!(
        "{}\npending = {{ refs = ['OBSR-147'], reason = 'missing lsrcmd5', http = 200 }}",
        PROBE.replace("/auth", "/linked")
    );
    fs::write(&scenario, &linked)?;
    diff("bearer", 1)?;
    assert_eq!(status()?, "checksum-mismatch");
    let report: Value = serde_json::from_slice(&fs::read(root.join("report/report.json"))?)?;
    let differences = report["steps"][0]["xml_differences"]
        .as_array()
        .context("link differences")?;
    for field in ["@lsrcmd5", "@srcmd5", "@md5"] {
        assert!(
            differences.iter().any(|d| d["checksum"] == true
                && d["path"].as_str().is_some_and(|path| path.ends_with(field))),
            "{field}"
        );
    }
    fs::write(
        &scenario,
        linked.replace("http = 200", "http = 200, only = 'checksum-mismatch'"),
    )?;
    let invalid = diff("bearer", 2)?;
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("pending.only"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polling_records_only_the_stable_response() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let endpoint = Endpoint::new(false);
    let url = spawn(&endpoint).await?;
    let recording = make_config(root, &url, &url)?;
    let scenario = root.join("scenarios/smoke/example.toml");
    let probe = format!(
        "{}\nuntil = [{{ selector = '//result/@dirty', absent = true }}, {{ selector = '//result/@code', equals = 'done' }}]\ninterval = 1\n",
        PROBE.replace("/auth", "/poll")
    );
    fs::write(&scenario, &probe)?;
    let record = [
        "record",
        "--target",
        "basic",
        "--suite",
        "smoke",
        "--out",
        "recordings",
    ];
    cli(root, &record, 0)?;
    assert_eq!(endpoint.setups.load(Ordering::Relaxed), 3);
    assert_eq!(
        fs::read_to_string(recording.join("001-probe.body.xml"))?,
        r#"<result code="done"/>"#
    );
    fs::write(
        &scenario,
        format!("{}\ntimeout = 1", probe.replace("/poll", "/dirty")),
    )?;
    let timeout = cli(root, &record, 2)?;
    assert!(String::from_utf8_lossy(&timeout.stdout).contains("**error**"));
    fs::write(&scenario, probe.replace("GET", "PUT"))?;
    cli(root, &record, 2)?;
    fs::write(&scenario, PROBE)?;
    let head = PROBE
        .replace("smoke/example", "second")
        .replace("GET", "HEAD")
        .replace("xml", "ignore");
    fs::write(
        root.join("scenarios/second.toml"),
        format!(
            "{head}\nuntil = [{{ selector = '/response/@status', equals = '200' }}]\ntimeout = 2"
        ),
    )?;
    cli(root, &[&record[..], &["--suite", "second"]].concat(), 0)?;
    let report: Value = serde_json::from_slice(&fs::read(root.join("report/report.json"))?)?;
    assert_eq!(report["steps"][0]["scenario"], "smoke/example");
    assert_eq!(report["steps"][1]["scenario"], "second");
    assert_eq!(report["steps"][1]["status"], "pass");
    Ok(())
}

#[test]
fn offline_lint_requires_recordings_and_valid_coverage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    make_config(root, "", "")?;
    let scenario = root.join("scenarios/smoke/example.toml");
    fs::write(&scenario, PROBE)?;
    let check = ["check-recordings"];
    cli(root, &check, 2)?;
    fs::write(
        &scenario,
        format!("unrecorded = 'awaiting oracle'\n{PROBE}"),
    )?;
    let known = root.join("known-differences.toml");
    fs::write(&known, BREAKING)?;
    cli(root, &check, 0)?;
    for invalid in [
        BREAKING.replace("covered_by = [\"smoke/example/probe\"]", ""),
        BREAKING.replace("smoke/example/probe", "smoke/example/absent"),
        BREAKING.replace("ref = \"B1\"", "ref = \"B11\""),
    ] {
        fs::write(&known, invalid)?;
        cli(root, &check, 2)?;
    }
    let b12 = BREAKING.replace("\"B1\"", "\"B12\"");
    fs::write(&known, &b12)?;
    cli(root, &check, 0)?;
    fs::write(
        &known,
        b12.replace("smoke/example/probe", "smoke/example/absent"),
    )?;
    let invalid = String::from_utf8(cli(root, &check, 2)?.stderr)?;
    assert!(
        invalid.contains("breaking change B12 covered_by refers to unknown step"),
        "{invalid}"
    );
    fs::write(&known, b12.replace("\"B12\"", "\"B11\""))?;
    let invalid = String::from_utf8(cli(root, &check, 2)?.stderr)?;
    assert!(
        invalid.contains("invalid breaking change ID \"B11\""),
        "{invalid}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b12_replay_requires_the_unsupported_xml_status() -> Result<()> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    make_config(root, "", "")?;
    fs::create_dir(root.join("scenarios/sizing"))?;
    for path in [
        "scenarios/sizing/checkconstraints.toml",
        "known-differences.toml",
        "upstream/api/directory.xsd",
        "upstream/api/status.rng",
    ] {
        fs::copy(fixture.join(path), root.join(path))?;
    }
    fs::write(
        root.join("schema-catalog.toml"),
        "[schemas]\nstatus = 'status.rng'\n",
    )?;
    let recordings = fixture.join("recordings/upstream");
    let recordings = recordings.to_str().context("non-UTF-8 recording path")?;
    for (xml_code, exit, outcome) in [
        ("unsupported", 0, "expected-diff"),
        ("invalid_argument", 1, "diff"),
    ] {
        let mut endpoint = Endpoint::new(true);
        endpoint.worker_code = Some(xml_code);
        let address = spawn(&endpoint).await?;
        fs::write(
            root.join("targets/bearer.toml"),
            format!(
                r#"
base_url = "{address}"
[identities.anonymous]
auth = "anonymous"
[identities.alice]
auth = "client-credentials"
login = "alice"
token_url = "{address}/token"
client_id = "runner"
client_secret_file = "../oauth-secret"
"#,
            ),
        )?;
        cli(
            root,
            &[
                "replay",
                "--target",
                "bearer",
                "--suite",
                "sizing",
                "--recordings",
                recordings,
            ],
            exit,
        )?;
        let report: Value = serde_json::from_slice(&fs::read(root.join("report/report.json"))?)?;
        assert_eq!(report["steps"][0]["status"], "pass", "{report}");
        assert_eq!(report["steps"][1]["status"], outcome, "{report}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cpio_record_and_replay_compare_ordered_member_contents() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let basic = spawn(&Endpoint::new(false)).await?;
    let bearer = spawn(&Endpoint::new(true)).await?;
    let recording = make_config(root, &basic, &bearer)?;
    let scenario = root.join("scenarios/smoke/example.toml");
    fs::write(
        &scenario,
        r#"
id = "smoke/example"

[[steps]]
kind = "http"
name = "archive"
identity = "member"
request = { method = "GET", path = "/archive" }
expect = { status = 200 }
body = { kind = "cpio" }

[[steps]]
kind = "http"
name = "archive-order"
identity = "member"
request = { method = "GET", path = "/archive-order" }
expect = { status = 200 }
body = { kind = "cpio" }

[[steps]]
kind = "http"
name = "archive-checksum"
identity = "member"
request = { method = "GET", path = "/archive-checksum" }
expect = { status = 200 }
body = { kind = "cpio" }
"#,
    )?;
    fs::write(
        root.join("known-differences.toml"),
        r#"
[[differences]]
scenario = "smoke/example"
step = "archive-checksum"
selector = "/cpio/member[@name='.errors']/@md5"
reason = "an attempted checksum waiver must not match"
ref = "test-cpio"
"#,
    )?;

    cli(
        root,
        &[
            "record",
            "--target",
            "basic",
            "--suite",
            "smoke",
            "--out",
            "recordings",
        ],
        0,
    )?;
    assert_eq!(
        fs::read(recording.join("001-archive.body.bin"))?,
        cpio_body("archive", false)
    );
    let canonical = recording.join("001-archive.c14n.xml");
    let check = ["check-recordings", "--recordings", "recordings"];
    cli(root, &check, 0)?;
    cli(
        root,
        &[
            "replay",
            "--target",
            "bearer",
            "--suite",
            "smoke",
            "--recordings",
            "recordings",
        ],
        1,
    )?;
    let report: Value = serde_json::from_slice(&fs::read(root.join("report/report.json"))?)?;
    let steps = report["steps"].as_array().context("report steps")?;
    assert_eq!(steps[0]["status"], "pass", "mtime is not compared");
    assert_eq!(steps[1]["status"], "diff");
    assert_eq!(steps[1]["xml_differences"][0]["kind"], "order");
    assert_eq!(steps[2]["status"], "checksum-mismatch");
    let checksum = &steps[2]["xml_differences"][0];
    assert_eq!(checksum["checksum"], true);
    assert_eq!(checksum["path"], "/cpio/member[@name='.errors']/@md5");

    let manifest = fs::read_to_string(&canonical)?;
    fs::write(&canonical, manifest.replace(".errors", ".changed"))?;
    let tampered = cli(root, &check, 1)?;
    assert!(
        String::from_utf8_lossy(&tampered.stdout)
            .contains("saved canonical XML differs from re-normalized response")
    );
    Ok(())
}

#[test]
fn p2_rpm_fixtures_match_p1_byte_for_byte() -> Result<()> {
    let scenarios = Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios");
    let p1 = scenarios.join("p1/data/buildinfo/fixtures");
    let p2 = scenarios.join("p2/data/osc-build/fixtures");
    for file in [
        "compat-alt-b-1-1.noarch.rpm",
        "compat-libc-1-1.noarch.rpm",
        "compat-filesystem-1-1.noarch.rpm",
    ] {
        let read_fixture = |directory: &Path| {
            let path = directory.join(file);
            fs::read(&path).with_context(|| format!("read {}", path.display()))
        };
        assert!(
            read_fixture(&p1)? == read_fixture(&p2)?,
            "p2 fixture {file} must match the p1 original"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_record_replay_diff_and_offline_check() -> Result<()> {
    let root = tempfile::tempdir()?;
    let basic_endpoint = Endpoint::new(false);
    let bearer_endpoint = Endpoint::new(true);
    let basic = spawn(&basic_endpoint).await?;
    let bearer = spawn(&bearer_endpoint).await?;
    let recording = make_config(root.path(), &basic, &bearer)?;
    let root = root.path();
    let report = root.join("report/report.json");
    let record = cli(
        root,
        &[
            "record",
            "--target",
            "basic",
            "--suite",
            "smoke",
            "--out",
            "recordings",
        ],
        0,
    )?;
    let manifest_path = recording.join("manifest.json");
    let manifest_bytes = fs::read(&manifest_path)?;
    for bytes in [&record.stdout, &record.stderr, &manifest_bytes] {
        assert_no_credentials(bytes);
    }
    let mut manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    assert_eq!(manifest["format"], 2);
    assert_eq!(manifest["rewrites"]["logins"]["member"], "member");
    let revision_path = recording.join("001-revision.c14n.xml");
    let revision = fs::read_to_string(&revision_path)?;
    assert!(
        revision.contains(r#"user="{{login:member}}""#),
        "recorded revision should normalize the login: {revision}"
    );
    assert!(
        revision.contains(r#"note="membership""#),
        "recorded revision should preserve text containing the login: {revision}"
    );
    assert!(
        !recording.join("004-large.body.bin").exists(),
        "oversized body must not be retained"
    );
    cli(root, &["check-recordings", "--recordings", "recordings"], 0)?;
    cli(
        root,
        &[
            "replay",
            "--target",
            "basic",
            "--suite",
            "smoke",
            "--recordings",
            "recordings",
        ],
        0,
    )?;
    let replay = cli(
        root,
        &[
            "replay",
            "--target",
            "bearer",
            "--suite",
            "smoke",
            "--recordings",
            "recordings",
        ],
        1,
    )?;
    for bytes in [replay.stdout, replay.stderr, fs::read(&report)?] {
        assert_no_credentials(&bytes);
    }
    let report_data: Value = serde_json::from_slice(&fs::read(&report)?)?;
    let steps = report_data["steps"].as_array().context("report steps")?;
    assert_eq!(steps[0]["step"], "revision");
    assert_eq!(
        steps
            .iter()
            .map(|step| step["status"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["pass", "checksum-mismatch", "diff", "diff"]
    );
    for detail in [
        "HTTP status",
        "media type",
        "different response header: x-log",
        "-build passed",
        "+build failed",
    ] {
        assert!(
            steps[2]["details"].to_string().contains(detail),
            "missing report detail {detail}"
        );
    }
    assert_eq!(
        bearer_endpoint.token_requests.load(Ordering::Relaxed),
        1,
        "token should be reused within a run"
    );
    cli(
        root,
        &[
            "diff", "--left", "basic", "--right", "bearer", "--suite", "smoke",
        ],
        1,
    )?;
    let diff: Value = serde_json::from_slice(&fs::read(&report)?)?;
    assert_eq!(diff["steps"][1]["status"], "expected-diff");
    assert!(
        diff["warnings"].to_string().contains("test-2"),
        "strict allowance should be stale"
    );
    assert_eq!(basic_endpoint.setups.load(Ordering::Relaxed), 3);
    assert_eq!(basic_endpoint.teardowns.load(Ordering::Relaxed), 3);
    assert_eq!(bearer_endpoint.setups.load(Ordering::Relaxed), 2);
    assert_eq!(bearer_endpoint.teardowns.load(Ordering::Relaxed), 2);

    let scenario = root.join("scenarios/smoke/example.toml");
    fs::write(&scenario, SUITE.replace(
        r#"{ method = "GET", path = "/revision" }"#,
        r#"{ method = "GET", path = "/revision", headers = { "x-new" = "different-request" } }"#,
    ))?;
    cli(root, &["check-recordings", "--recordings", "recordings"], 2)?;
    fs::write(scenario, SUITE)?;

    manifest["format"] = json!(1);
    manifest["rewrites"] = json!([[basic, "{{base_url}}"], ["member", "{{login:member}}"]]);
    serde_json::to_writer_pretty(fs::File::create(&manifest_path)?, &manifest)?;
    let legacy = cli(root, &["check-recordings", "--recordings", "recordings"], 2)?;
    let diagnostic = String::from_utf8_lossy(&legacy.stderr);
    assert!(
        diagnostic.contains("format 1") && diagnostic.contains("README"),
        "expected migration guidance for the legacy recording: {diagnostic}"
    );
    fs::write(&manifest_path, manifest_bytes)?;

    fs::write(revision_path, "<broken/>")?;
    cli(root, &["check-recordings", "--recordings", "recordings"], 1)?;
    fs::write(recording.join("001-revision.body.xml"), "<corrupt/>")?;
    cli(root, &["check-recordings", "--recordings", "recordings"], 2)?;
    Ok(())
}

const LOGIN_REWRITES: &str = r#"
id = "smoke/login-rewrites"
description = "Distinguish shared prose from target-specific logins"

[[steps]]
kind = "http"
name = "shared-prose"
identity = "member"
request = { method = "GET", path = "/shared-prose" }
expect = { status = 200 }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "identity-login"
identity = "member"
request = { method = "GET", path = "/identity-login" }
expect = { status = 200 }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "changed-prose"
identity = "member"
request = { method = "GET", path = "/changed-prose" }
expect = { status = 200 }
body = { kind = "xml" }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diff_runs_and_cleans_up_the_right_side_after_left_setup_failure() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let basic = Endpoint::new(false);
    let bearer = Endpoint::new(true);
    let basic_url = spawn(&basic).await?;
    let bearer_url = spawn(&bearer).await?;
    make_config(root, &basic_url, &bearer_url)?;
    fs::write(
        root.join("scenarios/smoke/example.toml"),
        SUITE
            .replace(
                r#"method = "PUT", path = "/setup""#,
                r#"method = "GET", path = "/auth""#,
            )
            .replacen("status = 204", "status = 200", 1),
    )?;

    let output = cli(
        root,
        &[
            "diff", "--left", "bearer", "--right", "basic", "--suite", "smoke",
        ],
        2,
    )?;
    let output = String::from_utf8(output.stdout)?;
    assert!(output.contains("left target execution"), "{output}");
    assert_eq!(bearer.teardowns.load(Ordering::Relaxed), 1);
    assert_eq!(basic.teardowns.load(Ordering::Relaxed), 1);
    Ok(())
}

const PHASE_STATUS_SUITE: &str = r#"
id = "smoke/example"
description = "Exercise setup and teardown status handling"

[[steps]]
kind = "http"
name = "revision"
identity = "member"
request = { method = "GET", path = "/revision" }
expect = { status = 200 }
body = { kind = "ignore" }
"#;

fn assert_phase_status_report(root: &Path, output: &Output, details: &[&[&str]]) -> Result<()> {
    let markdown = fs::read_to_string(root.join("report/report.md"))?;
    let json = fs::read_to_string(root.join("report/report.json"))?;
    let stdout = std::str::from_utf8(&output.stdout)?;
    let stderr = std::str::from_utf8(&output.stderr)?;
    for (source, text) in [
        ("stdout", stdout),
        ("stderr", stderr),
        ("report.md", markdown.as_str()),
        ("report.json", json.as_str()),
    ] {
        assert!(!text.contains(PHASE_SECRET), "leaked response in {source}");
        assert_no_credentials(text.as_bytes());
    }
    let report: Value = serde_json::from_str(&json)?;
    let steps = report["steps"].as_array().context("missing report steps")?;
    assert_eq!(steps.len(), details.len(), "{report}");
    for (step, expected) in steps.iter().zip(details) {
        assert_eq!(step["status"], "error");
        assert_eq!(step["details"], json!(expected));
        for detail in *expected {
            for text in [stdout, markdown.as_str()] {
                assert!(text.lines().any(|line| line.trim() == *detail), "{text}");
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_and_teardown_failures_report_only_safe_diagnostics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let basic = spawn(&Endpoint::new(false)).await?;
    let bearer = spawn(&Endpoint::new(true)).await?;
    make_config(root, &basic, &bearer)?;
    let scenario = root.join("scenarios/smoke/example.toml");
    let mut suite = PHASE_STATUS_SUITE.to_owned();
    let mut teardown = Vec::new();
    for (case, suffix) in [
        ("xml", " (abcdefghijklmnopqrstuvwxyz0123456789_abcdefghijk)"),
        ("html", " (ActiveRecord::InvalidForeignKey)"),
        ("deadlock", " (ActiveRecord::Deadlocked)"),
        ("lock-timeout", " (ActiveRecord::LockWaitTimeout)"),
        ("nested", ""),
        ("namespace", ""),
        ("attribute-namespace", ""),
        ("empty", ""),
        ("invalid", ""),
        ("long", ""),
        ("bare-token", ""),
        ("unknown", ""),
        ("malformed", ""),
    ] {
        suite.push_str(&format!(
            r#"
[[teardown]]
kind = "http"
name = "{case}"
identity = "member"
request = {{ method = "DELETE", path = "/phase-status/{case}" }}
expect = {{ status = 204 }}
body = {{ kind = "ignore" }}
"#
        ));
        teardown.push(format!("step {case}: setup/teardown got HTTP 500{suffix}"));
    }
    let teardown = format!("teardown: {}", teardown.join("; "));
    fs::write(&scenario, &suite)?;
    let record = |target, code| {
        cli(
            root,
            &[
                "record",
                "--target",
                target,
                "--suite",
                "smoke",
                "--out",
                "recordings",
            ],
            code,
        )
    };
    assert_phase_status_report(root, &record("bearer", 2)?, &[&[&teardown]])?;
    record("basic", 0)?;
    let replay = cli(
        root,
        &[
            "replay",
            "--target",
            "bearer",
            "--suite",
            "smoke",
            "--recordings",
            "recordings",
        ],
        2,
    )?;
    assert_phase_status_report(root, &replay, &[&[&teardown]])?;

    suite.push_str(
        r#"
[[setup]]
kind = "http"
name = "create"
identity = "member"
request = { method = "PUT", path = "/phase-status/xml" }
body = { kind = "ignore" }
"#,
    );
    fs::write(&scenario, suite)?;
    let diff = cli(
        root,
        &[
            "diff", "--left", "basic", "--right", "bearer", "--suite", "smoke",
        ],
        2,
    )?;
    assert_phase_status_report(
        root,
        &diff,
        &[
            &[
                "right target execution",
                "step create: setup/teardown got HTTP 500 (abcdefghijklmnopqrstuvwxyz0123456789_abcdefghijk)",
            ],
            &["right target execution", &teardown],
        ],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_setup_and_teardown_statuses_do_not_report_diagnostics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let bearer = spawn(&Endpoint::new(true)).await?;
    make_config(root, &bearer, &bearer)?;
    let phase_steps = r#"
[[setup]]
kind = "http"
name = "existing-cleanup"
identity = "member"
request = { method = "DELETE", path = "/missing" }
expect = { allow_not_found = true }
body = { kind = "ignore" }

[[setup]]
kind = "http"
name = "create"
identity = "member"
request = { method = "PUT", path = "/phase-status/xml" }
expect = { status = 500 }
body = { kind = "ignore" }

[[teardown]]
kind = "http"
name = "delete"
identity = "member"
request = { method = "DELETE", path = "/phase-status/html" }
expect = { status = 500 }
body = { kind = "ignore" }
"#;
    fs::write(
        root.join("scenarios/smoke/example.toml"),
        format!("{PHASE_STATUS_SUITE}{phase_steps}"),
    )?;
    let output = cli(
        root,
        &[
            "record",
            "--target",
            "bearer",
            "--suite",
            "smoke",
            "--out",
            "recordings",
        ],
        0,
    )?;
    let stdout = std::str::from_utf8(&output.stdout)?;
    let stderr = std::str::from_utf8(&output.stderr)?;
    let markdown = fs::read_to_string(root.join("report/report.md"))?;
    let json = fs::read_to_string(root.join("report/report.json"))?;
    for text in [stdout, stderr, markdown.as_str(), json.as_str()] {
        for value in [
            "setup/teardown got HTTP",
            "abcdefghijklmnopqrstuvwxyz0123456789_abcdefghijk",
            "ActiveRecord::InvalidForeignKey",
            PHASE_SECRET,
        ] {
            assert!(!text.contains(value), "unexpected diagnostic: {text}");
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_rewrites_preserve_shared_prose_in_replay_and_diff() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let basic = spawn(&Endpoint::new(false)).await?;
    let bearer = spawn(&Endpoint::new(true)).await?;
    make_config(root, &basic, &bearer)?;
    fs::write(
        root.join("scenarios/smoke/login-rewrites.toml"),
        LOGIN_REWRITES,
    )?;

    let suite = "smoke/login-rewrites";
    cli(
        root,
        &[
            "record",
            "--target",
            "basic",
            "--suite",
            suite,
            "--out",
            "recordings",
        ],
        0,
    )?;
    let replay = [
        "replay",
        "--target",
        "bearer",
        "--suite",
        suite,
        "--recordings",
        "recordings",
    ];
    let diff = [
        "diff", "--left", "basic", "--right", "bearer", "--suite", suite,
    ];
    let report_path = root.join("report/report.json");
    let expected = [
        ("shared-prose", "pass"),
        ("identity-login", "pass"),
        ("changed-prose", "diff"),
    ];
    for args in [replay.as_slice(), diff.as_slice()] {
        cli(root, args, 1)?;
        let report: Value = serde_json::from_slice(&fs::read(&report_path)?)?;
        let steps = report["steps"].as_array().context("report steps")?;
        assert_eq!(steps.len(), expected.len(), "{} report: {steps:?}", args[0]);
        for (step, (name, status)) in steps.iter().zip(expected) {
            assert_eq!(step["step"], name, "{} report step", args[0]);
            assert_eq!(
                step["status"], status,
                "{} report for {name}: {step}",
                args[0]
            );
        }
    }
    cli(
        root,
        &[
            "check-recordings",
            "--suite",
            suite,
            "--recordings",
            "recordings",
        ],
        0,
    )?;
    Ok(())
}
