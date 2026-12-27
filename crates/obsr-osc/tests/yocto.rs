use std::{fs, process::Output, time::Duration};

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use serde::Deserialize;
use tempfile::TempDir;
use tokio::process::Command;
#[cfg(unix)]
use wiremock::matchers::body_bytes;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONFIG: &str = "/source/P/_yocto";
const HISTORY: &str = "/source/P/_yocto/history?before=9&limit=2";
const SYNC: &str = "/source/L/_yocto?cmd=sync";
const SYNC_STATUS: &str = "/source/L/_yocto/sync";
const PLAN: &str = "/source/P/_yocto?cmd=plan";
const PLAN_STATUS: &str = "/source/P/_yocto/plan";
const WHY: &str = "/source/P/_yocto/why?repository=repo&arch=x86_64&package=pkg:debug";
const DIFF: &str =
    "/source/P/_yocto/why?repository=repo&arch=x86_64&package=pkg:debug&task=do_compile";
const OK: &str = r#"<status code="ok"><summary>Ok</summary></status>"#;
const RECEIPT: &str =
    r#"<status code="ok"><summary>Ok</summary><data name="repo/x86_64">7</data></status>"#;
const YAML: &str = "# preserve comments\nkey: [one, two]\n";

fn sandbox(url: &str) -> TempDir {
    let dir = tempfile::tempdir().expect("temporary working directory");
    fs::write(
        dir.path().join("oscrc"),
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write oscrc");
    dir
}

fn osc(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_osc"));
    cmd.env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("TMPDIR", dir.path())
        .current_dir(dir.path())
        .args(["yocto"])
        .kill_on_drop(true);
    cmd
}

async fn run(cmd: &mut Command) -> Output {
    tokio::time::timeout(Duration::from_secs(6), cmd.output())
        .await
        .expect("osc exceeded the subprocess watchdog")
        .expect("run osc yocto")
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("UTF-8 stdout")
}

fn failure(output: Output) -> String {
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert!(!stderr.is_empty());
    stderr
}

fn get(target: &str, response: &str) -> ScriptedStep {
    ScriptedStep::new("GET", target, 200, response)
}

fn post(target: &str, response: &str) -> ScriptedStep {
    ScriptedStep::new("POST", target, 200, response)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct XmlOutput {
    #[serde(rename = "$text")]
    text: String,
    #[serde(rename = "@state")]
    state: String,
    #[serde(rename = "@next_before")]
    next_before: Option<i64>,
    revision: Vec<XmlRevision>,
    target: Vec<XmlTarget>,
    direct: Vec<XmlCause>,
    root: Option<String>,
}

#[derive(Debug, Deserialize)]
struct XmlRevision {
    #[serde(rename = "@rev")]
    rev: i64,
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct XmlTarget {
    #[serde(rename = "@repository")]
    repository: String,
    #[serde(rename = "@arch")]
    arch: String,
    #[serde(rename = "@generation")]
    generation: i64,
}

#[derive(Debug, Deserialize)]
struct XmlCause {
    #[serde(rename = "@name")]
    name: String,
}

fn xml(text: &str) -> XmlOutput {
    quick_xml::de::from_str(text).unwrap_or_else(|error| panic!("invalid XML: {error}: {text:?}"))
}

#[tokio::test]
async fn nested_help_and_invalid_option_combinations_do_not_contact_api() {
    let server = ScriptedServer::start([]).await;
    let dir = sandbox(&server.uri());
    for (args, flags) in [
        (&["--help"][..], &["config", "sync", "plan", "why"][..]),
        (
            &["config", "--help"],
            &[
                "--rev",
                "--history",
                "--edit",
                "--before",
                "--limit",
                "--comment",
                "--xml",
            ],
        ),
        (&["sync", "--help"], &["--wait", "--timeout", "--xml"]),
        (
            &["plan", "--help"],
            &["--repository", "--arch", "--wait", "--timeout", "--xml"],
        ),
        (&["why", "--help"], &["--task", "--xml"]),
    ] {
        let text = success(run(osc(&dir).args(args)).await);
        for flag in flags {
            assert!(text.contains(flag), "{args:?}: {text}");
        }
    }
    for args in [
        &["config", "P", "--rev", "2", "--history"][..],
        &["config", "P", "--rev", "2", "--edit"],
        &["config", "P", "--history", "--edit"],
        &["config", "P", "--before", "3"],
        &["config", "P", "--limit", "3"],
        &["config", "P", "--comment", "note"],
        &["sync", "L", "--timeout", "1"],
        &["plan", "P", "--timeout", "1"],
    ] {
        failure(run(osc(&dir).args(args)).await);
    }
    server.verify().unwrap();
}

#[tokio::test]
async fn config_reads_latest_and_revision_and_history_keeps_the_cursor() {
    let history = format!(
        r#"<history next_before="7"><revision rev="8" sha256="{}"><time>1710090000</time><user>alice</user><comment>reviewed &amp; approved</comment></revision></history>"#,
        "a".repeat(64),
    );
    let server = ScriptedServer::start([
        get(CONFIG, YAML),
        get("/source/P/_yocto?rev=8", "key: old\n"),
        get(HISTORY, &history),
        get(HISTORY, &history),
    ])
    .await;
    let dir = sandbox(&server.uri());
    assert_eq!(success(run(osc(&dir).args(["config", "P"])).await), YAML);
    let text = success(run(osc(&dir).args(["config", "P", "--rev", "8", "--xml"])).await);
    assert!(xml(&text).text.contains("key: old"), "{text}");
    let args = ["config", "P", "--history", "--before", "9", "--limit", "2"];
    let text = success(run(osc(&dir).args(args)).await);
    for expected in ["alice", "reviewed & approved", "--before 7"] {
        assert!(text.contains(expected), "{text}");
    }
    let text = success(run(osc(&dir).args(args).arg("--xml")).await);
    let history = xml(&text);
    assert_eq!(history.next_before, Some(7));
    assert_eq!(history.revision.len(), 1);
    assert_eq!(history.revision[0].rev, 8);
    assert_eq!(
        history.revision[0].comment.as_deref(),
        Some("reviewed & approved")
    );
    server.verify().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unchanged_yaml_is_not_uploaded() {
    let server = ScriptedServer::start([get(CONFIG, YAML)]).await;
    let dir = sandbox(&server.uri());
    success(
        run(osc(&dir)
            .args(["config", "P", "--edit"])
            .env("EDITOR", "/bin/true"))
        .await,
    );
    server.verify().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn edit_round_trips_yaml_and_can_create_the_first_config() {
    const EDITOR: &str = r#"/bin/sh -c 'printf "extra: true\n" >> "$1"' osc-editor"#;
    for exists in [true, false] {
        let initial = if exists { YAML } else { "" };
        let changed = format!("{initial}extra: true\n");
        let response = if exists {
            ResponseTemplate::new(200)
                .set_body_string(YAML)
                .insert_header("ETag", "\"original\"")
        } else {
            ResponseTemplate::new(404)
                .set_body_raw(
                    r#"<status code="unknown_yocto_config"/>"#,
                    "application/xml",
                )
                .insert_header("x-opensuse-errorcode", "unknown_yocto_config")
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(CONFIG))
            .respond_with(response)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(CONFIG))
            .and(query_param("comment", "edited locally"))
            .and(body_bytes(changed))
            .respond_with(ResponseTemplate::new(200).set_body_raw(OK, "application/xml"))
            .mount(&server)
            .await;
        let dir = sandbox(&server.uri());
        let text = success(
            run(osc(&dir)
                .args([
                    "config",
                    "P",
                    "--edit",
                    "--comment",
                    "edited locally",
                    "--xml",
                ])
                .env("EDITOR", EDITOR))
            .await,
        );
        assert_eq!(xml(&text).state, "saved");
        let requests = server.received_requests().await.expect("recorded requests");
        assert_eq!(
            requests
                .iter()
                .map(|request| request.method.as_str())
                .collect::<Vec<_>>(),
            ["GET", "GET", "PUT"],
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_edit_does_not_overwrite_and_keeps_the_user_draft() {
    let server = MockServer::start().await;
    let dir = sandbox(&server.uri());
    for (priority, etag) in [(1, "\"one\""), (2, "\"two\"")] {
        Mock::given(method("GET"))
            .and(path(CONFIG))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(YAML)
                    .insert_header("ETag", etag),
            )
            .with_priority(priority)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("PUT"))
        .and(path(CONFIG))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let stderr = failure(run(osc(&dir).args(["config", "P", "--edit"]).env(
        "EDITOR",
        r#"/bin/sh -c 'printf "%s" "$1" > draft-path; printf "extra: true\n" >> "$1"' osc-editor"#,
    )).await);
    let draft =
        fs::read_to_string(dir.path().join("draft-path")).expect("editor records draft path");
    assert!(stderr.contains(&draft), "{stderr}");
    assert_eq!(
        fs::read_to_string(draft).expect("draft survives conflict"),
        format!("{YAML}extra: true\n")
    );
}

#[tokio::test]
async fn why_queries_attribution_and_task_diff_and_removes_terminal_injection() {
    let attribution = "<why><direct kind=\"variable\" name=\"VAR&#x9b;31m&#x0d;\"/><root>root-unit</root><origin>recipe.bb</origin><appends><append layer=\"meta\" path=\"extra.bbappend\" commit=\"abc\"/></appends></why>";
    let diff = "changed <value> & source\nsecond\x1b[31m\u{009b}0m\r\n";
    let server = ScriptedServer::start([
        get(WHY, attribution),
        get(WHY, attribution),
        get(DIFF, diff),
        get(DIFF, diff),
    ])
    .await;
    let dir = sandbox(&server.uri());
    let args = ["why", "P", "repo", "x86_64", "pkg:debug"];
    let text = success(run(osc(&dir).args(args)).await);
    for expected in ["VAR", "root-unit", "recipe.bb", "extra.bbappend"] {
        assert!(text.contains(expected), "{text}");
    }
    assert_safe(&text);
    let text = success(run(osc(&dir).args(args).arg("--xml")).await);
    let why = xml(&text);
    assert_eq!(why.root.as_deref(), Some("root-unit"));
    assert_eq!(why.direct.len(), 1);
    assert!(why.direct[0].name.starts_with("VAR"));
    assert_safe(&why.direct[0].name);
    let args = [
        "why",
        "P",
        "repo",
        "x86_64",
        "pkg:debug",
        "--task",
        "do_compile",
    ];
    let text = success(run(osc(&dir).args(args)).await);
    assert!(text.contains("changed <value> & source\nsecond"), "{text}");
    assert_safe(&text);
    let text = success(run(osc(&dir).args(args).arg("--xml")).await);
    let diff = xml(&text).text;
    assert!(diff.contains("changed <value> & source\nsecond"), "{diff}");
    assert_safe(&diff);
}

fn assert_safe(text: &str) {
    assert!(!text.contains(['\x1b', '\u{009b}', '\r']), "{text:?}");
}

#[tokio::test]
async fn authorization_errors_do_not_trigger_retries_or_leak_terminal_controls() {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", CONFIG, 401, r#"<status code="authentication_required"><summary>sign in required</summary></status>"#),
        ScriptedStep::new("POST", PLAN, 403, r#"<status code="permission_denied"><summary>planning forbidden&#x9b;31m&#x0d;</summary><details>requires maintainer&#x9b;</details></status>"#),
    ])
    .await;
    let dir = sandbox(&server.uri());
    let stderr = failure(
        run(osc(&dir)
            .env("OSC_ACCESS_TOKEN", "test-api-token")
            .args(["config", "P"]))
        .await,
    );
    assert!(
        stderr.contains("401") || stderr.contains("authentication_required"),
        "{stderr}"
    );
    let stderr = failure(run(osc(&dir).args(["plan", "P", "--wait", "--xml"])).await);
    assert!(
        stderr.contains("403") || stderr.contains("permission_denied"),
        "{stderr}"
    );
    assert!(stderr.contains("planning forbidden"), "{stderr}");
    assert_safe(&stderr);
    server.verify().unwrap();
}

#[tokio::test]
async fn sync_fires_once_and_wait_handles_pending_running_and_immediately_idle() {
    let server = ScriptedServer::start([
        post(SYNC, OK),
        post(SYNC, OK),
        get(SYNC_STATUS, r#"<sync state="pending"/>"#),
        get(SYNC_STATUS, r#"<sync state="running"/>"#),
        get(SYNC_STATUS, r#"<sync state="idle"/>"#),
        post(SYNC, OK),
        get(SYNC_STATUS, r#"<sync state="idle"/>"#),
    ])
    .await;
    let dir = sandbox(&server.uri());
    success(run(osc(&dir).args(["sync", "L"])).await);
    let text = success(run(osc(&dir).args(["sync", "L", "--wait", "--xml"])).await);
    assert_eq!(xml(&text).state, "idle");
    success(run(osc(&dir).args(["sync", "L", "--wait"])).await);
    server.verify().unwrap();
}

#[tokio::test]
async fn plan_receipt_stays_fixed_and_every_target_must_finish() {
    const SCOPED: &str = "/source/P/_yocto?cmd=plan&repository=repo&arch=x86_64";
    const RECEIPTS: &str = r#"<status code="ok"><summary>Ok</summary><data name="repo/x86_64">7</data><data name="other/aarch64">3</data></status>"#;
    let server = ScriptedServer::start([
        post(SCOPED, RECEIPT),
        post(SCOPED, RECEIPT),
        post(PLAN, RECEIPTS),
        get(PLAN_STATUS, r#"<yoctoplans><target repository="repo" arch="x86_64" requested="7" installed="6" phase="failed"/><target repository="other" arch="aarch64" requested="3" installed="3" phase="idle"/></yoctoplans>"#),
        get(PLAN_STATUS, r#"<yoctoplans><target repository="repo" arch="x86_64" requested="8" installed="8" phase="idle"/><target repository="other" arch="aarch64" requested="5" installed="3" phase="planning"/></yoctoplans>"#),
        get(PLAN_STATUS, r#"<yoctoplans><target repository="repo" arch="x86_64" requested="8" installed="8" phase="idle"/><target repository="other" arch="aarch64" requested="5" installed="4" phase="idle"/></yoctoplans>"#),
    ])
    .await;
    let dir = sandbox(&server.uri());
    let scope = ["plan", "P", "--repository", "repo", "--arch", "x86_64"];
    let text = success(run(osc(&dir).args(scope)).await);
    for expected in ["repo", "x86_64", "7"] {
        assert!(text.contains(expected), "{text}");
    }
    let text = success(run(osc(&dir).args(scope).arg("--xml")).await);
    let requested = xml(&text);
    assert_eq!(requested.state, "requested");
    let targets = requested.target;
    assert_eq!(targets.len(), 1);
    assert_eq!(
        (
            targets[0].repository.as_str(),
            targets[0].arch.as_str(),
            targets[0].generation
        ),
        ("repo", "x86_64", 7)
    );
    let text = success(run(osc(&dir).args(["plan", "P", "--wait", "--xml"])).await);
    let output = xml(&text);
    assert_eq!(output.state, "complete");
    assert_eq!(output.target.len(), 2);
    assert!(
        output
            .target
            .iter()
            .any(|row| row.repository == "repo" && row.generation == 7)
    );
    assert!(
        output
            .target
            .iter()
            .any(|row| row.repository == "other" && row.generation == 3)
    );
    server.verify().unwrap();
}

#[tokio::test]
async fn qualifying_plan_failure_stops_without_retriggering() {
    let server = ScriptedServer::start([
        post("/source/P/_yocto?cmd=plan&arch=x86_64", RECEIPT),
        get("/source/P/_yocto/plan?arch=x86_64", r#"<yoctoplans><target repository="repo" arch="x86_64" requested="7" installed="7" phase="failed"/></yoctoplans>"#),
    ])
    .await;
    let dir = sandbox(&server.uri());
    let stderr = failure(run(osc(&dir).args(["plan", "P", "--arch", "x86_64", "--wait"])).await);
    assert!(
        stderr.contains("repo") && stderr.contains("x86_64"),
        "{stderr}"
    );
    server.verify().unwrap();
}

#[tokio::test]
async fn wait_deadline_applies_to_repeated_pending_status_and_stalled_http() {
    let sync = MockServer::start().await;
    let sync_dir = sandbox(&sync.uri());
    Mock::given(method("POST"))
        .and(path("/source/L/_yocto"))
        .and(query_param("cmd", "sync"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(OK, "application/xml"))
        .expect(1)
        .mount(&sync)
        .await;
    Mock::given(method("GET"))
        .and(path(SYNC_STATUS))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(r#"<sync state="pending"/>"#, "application/xml"),
        )
        .expect(2..)
        .mount(&sync)
        .await;

    let plan = MockServer::start().await;
    let plan_dir = sandbox(&plan.uri());
    Mock::given(method("POST"))
        .and(path(CONFIG))
        .and(query_param("cmd", "plan"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(RECEIPT, "application/xml"))
        .expect(1)
        .mount(&plan)
        .await;
    Mock::given(method("GET"))
        .and(path(PLAN_STATUS))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .expect(1)
        .mount(&plan)
        .await;

    let mut sync_cmd = osc(&sync_dir);
    let mut plan_cmd = osc(&plan_dir);
    let results = tokio::join!(
        run(sync_cmd.args(["sync", "L", "--wait", "--timeout", "1"])),
        run(plan_cmd.args(["plan", "P", "--wait", "--timeout", "1"])),
    );
    for output in [results.0, results.1] {
        let stderr = failure(output).to_ascii_lowercase();
        assert!(
            stderr.contains("timed out") || stderr.contains("timeout"),
            "{stderr}"
        );
    }
}
