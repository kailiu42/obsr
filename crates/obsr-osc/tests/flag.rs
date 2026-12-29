use std::process::Output;

use obsr_osc_core::store::Store;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

const PROJECT: &str = "/source/P/_meta";
const PACKAGE: &str = "/source/P/K/_meta";
const LOGICAL: &str = "/source/P/_yocto/check/K";
const TAG: &str = "\"current,opaque\"";

fn osc(server: &ScriptedServer) -> (TempDir, Command) {
    let cwd = tempfile::tempdir().expect("working directory");
    let config = cwd.path().join("oscrc");
    let url = server.uri();
    std::fs::write(
        &config,
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("oscrc");
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .current_dir(cwd.path())
        .env_clear()
        .env("HOME", cwd.path())
        .env("XDG_STATE_HOME", cwd.path().join("state"))
        .env("OSC_CONFIG", config)
        .kill_on_drop(true)
        .args(["flag", "check"]);
    (cwd, command)
}

async fn run(server: &ScriptedServer, args: &[&str]) -> Output {
    let (_cwd, mut command) = osc(server);
    command
        .args(args)
        .output()
        .await
        .expect("run osc flag check")
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn failure(output: Output, message: &str) {
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "{stderr:?} missing {message:?}");
}

fn get(path: &str, body: &str) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, body)
}

fn tagged(path: &str, body: &str) -> ScriptedStep {
    get(path, body).with_response_header("ETag", TAG)
}

fn put(path: &str, body: &str, status: u16) -> ScriptedStep {
    ScriptedStep::new("PUT", path, status, "")
        .with_body(body, false)
        .with_header("If-Match", TAG)
}

#[tokio::test]
async fn flags_replace_append_and_remove_only_the_exact_scope() {
    for (path, root, target) in [
        (PROJECT, r#"project name="P""#, &["P"][..]),
        (PACKAGE, r#"package name="K" project="P""#, &["P", "K"][..]),
    ] {
        for (args, attributes) in [
            (&[][..], ""),
            (&["--repo", "R"][..], r#" repository="R""#),
            (&["--arch", "A"][..], r#" arch="A""#),
            (
                &["--repo", "R", "--arch", "A"][..],
                r#" repository="R" arch="A""#,
            ),
        ] {
            let meta = |check: &str| {
                let close = root.split(' ').next().expect("root name");
                format!(
                    "<?xml version='1.0'?><{root} unknown='x'><person userid='a' role='maintainer'/>{check}<x><check><disable/></check></x></{close}>"
                )
            };
            let unrelated = "<enable repository='Other' /><extension value='&amp;' />";
            let begin = meta(&format!("<check>{unrelated}</check>"));
            let enabled = meta(&format!("<check>{unrelated}<enable{attributes}/></check>"));
            let with_unknown = |state| {
                meta(&format!(
                    "<check><{state}{attributes} extra='v'><future/></{state}>{unrelated}</check>"
                ))
            };
            let server = ScriptedServer::start([
                tagged(path, &begin),
                put(path, &enabled, 200),
                tagged(path, &with_unknown("enable")),
                put(path, &with_unknown("disable"), 200),
                tagged(path, &with_unknown("disable")),
                put(path, &begin, 200),
            ])
            .await;
            for set in ["enable", "disable", "inherit"] {
                let mut command = target.to_vec();
                command.extend_from_slice(args);
                command.extend(["--set", set]);
                assert_eq!(success(run(&server, &command).await), "");
            }
            server.verify().expect("exact scoped edits");
        }
    }
}

#[tokio::test]
async fn last_rule_is_removed_and_explicit_global_enable_is_kept() {
    let empty = r#"<project name="P"/>"#;
    let enabled = r#"<project name="P"><check><enable/></check></project>"#;
    let server = ScriptedServer::start([
        tagged(PROJECT, empty),
        put(PROJECT, enabled, 200),
        tagged(PROJECT, enabled),
        put(PROJECT, r#"<project name="P"></project>"#, 200),
    ])
    .await;
    success(run(&server, &["P", "--set", "enable"]).await);
    success(run(&server, &["P", "--set", "inherit"]).await);
    server.verify().expect("empty container omitted");
}

#[tokio::test]
async fn check_resolution_reports_precedence_and_provenance() {
    let baseline =
        r#"<project name="P"><check><enable repository="R" arch="A"/></check></project>"#;
    for (rules, scope, expected) in [
        (
            "<disable/>",
            ["R", "A"],
            "effective: disable (package, global)\n",
        ),
        (
            r#"<disable repository="R"/><enable arch="A"/>"#,
            ["R", "A"],
            "effective: disable (package, repo=R)\n",
        ),
        (
            r#"<disable repository="R"/><disable arch="A"/><enable repository="R" arch="A"/>"#,
            ["R", "A"],
            "effective: enable (package, repo=R arch=A)\n",
        ),
        (
            r#"<disable arch="A"/><enable arch="A"/><enable/>"#,
            ["X", "A"],
            "effective: disable (package, arch=A)\n",
        ),
        (
            "",
            ["R", "A"],
            "effective: enable (project, repo=R arch=A)\n",
        ),
        ("", ["X", "A"], "effective: enable (default, global)\n"),
    ] {
        let body = format!("<package project='P' name='K'><check>{rules}</check></package>");
        let mut steps = vec![get(PACKAGE, &body)];
        if rules.is_empty() {
            steps.push(get(PROJECT, baseline));
        }
        let server = ScriptedServer::start(steps).await;
        let output =
            success(run(&server, &["P", "K", "--repo", scope[0], "--arch", scope[1]]).await);
        assert!(output.ends_with(expected), "{output:?}");
        server.verify().expect("resolve matching scope");
    }
}

#[tokio::test]
async fn working_copy_is_inferred_only_without_an_explicit_target() {
    let server = ScriptedServer::start([
        get(
            PACKAGE,
            r#"<package project="P" name="K"><check><enable/></check></package>"#,
        ),
        get(
            PROJECT,
            r#"<project name="P"><check><disable/></check></project>"#,
        ),
        get(
            PROJECT,
            r#"<project name="P"><check><enable/></check></project>"#,
        ),
    ])
    .await;
    let (cwd, mut command) = osc(&server);
    let store = Store::open_unchecked(cwd.path()).expect("open store");
    store.set_project(Some("P")).expect("project marker");
    store.set_package(Some("K")).expect("package marker");
    assert_eq!(
        success(command.output().await.expect("infer package")),
        "package: enable global\n"
    );
    assert_eq!(
        success(command.arg("P").output().await.expect("explicit project")),
        "project: disable global\n"
    );
    let (project_dir, mut command) = osc(&server);
    let project = Store::open_unchecked(project_dir.path()).expect("open project store");
    project.set_project(Some("P")).expect("project marker");
    assert_eq!(
        success(command.output().await.expect("infer project")),
        "project: enable global\n"
    );
    project.set_package(Some("K")).expect("package marker");
    std::fs::write(project_dir.path().join(".osc/_packages"), "<project/>").expect("tracking file");
    failure(command.output().await.expect("ambiguous copy"), "Ambiguous");
    failure(run(&server, &[]).await, "Specify a project");
    server.verify().expect("only unambiguous requests");
}

#[tokio::test]
async fn flag_writes_reject_missing_weak_and_malformed_validators() {
    let body = r#"<project name="P"/>"#;
    let server = ScriptedServer::start([
        get(PROJECT, body),
        get(PROJECT, body).with_response_header("ETag", "W/\"weak\""),
        get(PROJECT, body).with_response_header("ETag", "\"first\", \"second\""),
        get(PROJECT, body).with_response_header("ETag", "*"),
        get(PROJECT, body).with_response_header("ETag", "unquoted"),
    ])
    .await;
    for _ in 0..5 {
        failure(
            run(&server, &["P", "--set", "disable"]).await,
            "strong ETag",
        );
    }
    server.verify().expect("no unsafe PUT");
}

#[tokio::test]
async fn flag_writes_do_not_follow_links_retry_conflicts_or_replace_duplicates() {
    let duplicate = r#"<project name="P"><check><disable/><enable/></check></project>"#;
    let before = r#"<project name="P"><person userid="old" role="maintainer"/></project>"#;
    let after = r#"<project name="P"><person userid="old" role="maintainer"/><check><disable/></check></project>"#;
    let server = ScriptedServer::start([
        tagged(PACKAGE, r#"<package project="Other" name="K"/>"#),
        tagged(PACKAGE, r#"<package project="P" name="Other"/>"#),
        tagged(PACKAGE, r#"<package name="K"/>"#),
        tagged(PROJECT, duplicate),
        tagged(PROJECT, before),
        put(PROJECT, after, 412).with_response_header("ETag", "\"changed-maintainer\""),
        tagged(PROJECT, before),
        put(PROJECT, after, 307).with_response_header("Location", "/source/Other/_meta"),
        ScriptedStep::new("GET", PACKAGE, 403, r#"<status code="forbidden"/>"#),
        ScriptedStep::new("GET", PACKAGE, 404, r#"<status code="unknown_project"/>"#),
    ])
    .await;
    for _ in 0..3 {
        failure(
            run(&server, &["P", "K", "--set", "disable"]).await,
            "refusing to follow a link",
        );
    }
    failure(
        run(&server, &["P", "--set", "enable"]).await,
        "duplicate check rules",
    );
    failure(
        run(&server, &["P", "--set", "disable"]).await,
        "reread the rules",
    );
    failure(run(&server, &["P", "--set", "disable"]).await, "307");
    failure(run(&server, &["P", "K", "--set", "disable"]).await, "403");
    failure(run(&server, &["P", "K", "--set", "disable"]).await, "404");
    server
        .verify()
        .expect("no fallback or retry on unrelated errors");
}

#[tokio::test]
async fn composition_rules_use_only_the_compositions_logical_resource() {
    let missing = || ScriptedStep::new("GET", PACKAGE, 404, r#"<status code="unknown_package"/>"#);
    let disabled = r#"<check><disable repository="R" arch="A"/></check>"#;
    let server = ScriptedServer::start([
        missing(),
        tagged(LOGICAL, "<check/>"),
        put(LOGICAL, disabled, 200),
        missing(),
        tagged(LOGICAL, disabled),
        missing(),
        tagged(LOGICAL, disabled),
        put(LOGICAL, "<check/>", 200),
        missing(),
        get(LOGICAL, disabled).with_response_header("ETag", "W/\"weak\""),
    ])
    .await;
    let mut args = vec!["P", "K", "--repo", "R", "--arch", "A"];
    args.extend(["--set", "disable"]);
    success(run(&server, &args).await);
    assert_eq!(
        success(run(&server, &args[..6]).await),
        "composition package: disable repo=R arch=A\neffective: disable (composition package, repo=R arch=A)\n"
    );
    args[7] = "inherit";
    success(run(&server, &args).await);
    failure(run(&server, &args).await, "strong ETag");
    server.verify().expect("only composition-owned edits");
}
