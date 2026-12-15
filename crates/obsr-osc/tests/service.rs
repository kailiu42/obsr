use std::process::Output;

use obsr_model::service::MAX_SERVICE_BYTES;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use obsr_osc_core::wc::checkout::{CheckoutOptions, init_package};
use tempfile::TempDir;
use tokio::process::Command;
use url::Url;

const RUN: &str = "/source/P/K?cmd=runservice";
const WAIT: &str = "/source/P/K?cmd=waitservice";
const MERGE: &str = "/source/P/K?cmd=mergeservice";
const PROJECT_SERVICES: &str = "/source/P/K?cmd=getprojectservices";
const FALLBACK: &str = "/source/P/_project?cmd=getprojectservices";
const OK: &str = "<status code=\"ok\" />\n";

fn osc(api: &str) -> (TempDir, Command) {
    let dir = tempfile::tempdir().expect("temporary working directory");
    let config = dir.path().join("oscrc");
    std::fs::write(
        &config,
        format!(
            "[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\nhttp_retries=2\n"
        ),
    )
    .expect("write oscrc");
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("OSC_CONFIG", config)
        .kill_on_drop(true);
    (dir, command)
}

fn checkout(dir: &TempDir, api: &str) {
    init_package(
        dir.path(),
        &Url::parse(api).expect("working copy API URL"),
        "P",
        "K",
        &CheckoutOptions::default(),
    )
    .expect("working copy");
}

fn post(path: &str, status: u16, body: impl AsRef<[u8]>) -> ScriptedStep {
    ScriptedStep::new("POST", path, status, body)
}

async fn command(osc: &mut Command, args: &[&str]) -> Output {
    osc.arg("service")
        .args(args)
        .output()
        .await
        .expect("run osc")
}

fn check(output: Output, code: i32, stdout: &str, stderr: &str) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), stdout, "stdout");
    assert_eq!(String::from_utf8_lossy(&output.stderr), stderr, "stderr");
}

#[tokio::test]
async fn remote_commands_resolve_targets_and_send_only_the_observed_requests() {
    let server = ScriptedServer::start([
        post(RUN, 200, OK),
        post(WAIT, 200, OK),
        post(WAIT, 200, OK),
        post(
            MERGE,
            200,
            r#"<revision rev="23"><comment>merged services</comment></revision>"#,
        ),
    ])
    .await;
    let (_dir, mut cli) = osc(&server.uri());
    check(
        command(&mut cli, &["rr", "P/K", "--quiet"]).await,
        0,
        "ok\n",
        "",
    );

    let (dir, mut cli) = osc(&server.uri());
    checkout(&dir, &server.uri());
    check(command(&mut cli, &["wait"]).await, 0, "ok\n", "");

    let (_dir, mut cli) = osc(&server.uri());
    check(
        command(&mut cli, &["merge", "P", "K"]).await,
        0,
        "None\n",
        "",
    );
    server.verify().expect("service wire requests in order");
}

#[tokio::test]
async fn failed_wait_preserves_http_error_and_never_sends_merge() {
    let server = ScriptedServer::start([post(
        WAIT,
        400,
        "<status code='source_service_failed'><summary>service failed</summary></status>",
    )])
    .await;
    let (_dir, mut cli) = osc(&server.uri());
    check(
        command(&mut cli, &["merge", "P", "K"]).await,
        1,
        "",
        "Server returned an error: HTTP Error 400: Bad Request\n\
         The service for project 'P' package 'K' failed\n\
         service failed\n",
    );
    server
        .verify()
        .expect("no merge after an HTTP wait failure");
}

#[tokio::test]
async fn successful_http_wait_requires_an_ok_status_document() {
    for (body, message) in [
        (
            r#"<status code="failed"/>"#,
            "source service returned status failed",
        ),
        ("<status/>", "source service returned status None"),
        (
            r#"<revision code="ok" rev="1"/>"#,
            "expected a source service <status> receipt",
        ),
        (
            r#"<status code="ok"/><trailing/>"#,
            "expected a source service <status> receipt",
        ),
        (
            "<status code='ok'><summary>&#0;</summary></status>",
            "expected a source service <status> receipt",
        ),
    ] {
        let server = ScriptedServer::start([post(WAIT, 200, body)]).await;
        let (_dir, mut cli) = osc(&server.uri());
        check(
            command(&mut cli, &["merge", "P/K"]).await,
            1,
            "",
            &format!("*** Error: {message}\n"),
        );
        server
            .verify()
            .expect("no merge after an invalid wait receipt");
    }

    let server = ScriptedServer::start([post(RUN, 200, "<status/>")]).await;
    let (_dir, mut cli) = osc(&server.uri());
    check(
        command(&mut cli, &["remoterun", "P/K"]).await,
        1,
        "",
        "*** Error: source service returned status None\n",
    );
    server.verify().expect("one run with an invalid receipt");
}

#[tokio::test]
async fn merge_validates_the_revision_and_preserves_its_optional_code() {
    for (body, exit, stdout, stderr) in [
        (r#"<revision rev="23" code="merged"/>"#, 0, "merged\n", ""),
        (
            "<status code='ok'/>",
            1,
            "",
            "*** Error: expected a source service <revision rev=\"…\"> receipt\n",
        ),
        (
            "<revision/>",
            1,
            "",
            "*** Error: expected a source service <revision rev=\"…\"> receipt\n",
        ),
        (
            "<revision rev='invalid'/>",
            1,
            "",
            "*** Error: expected a source service <revision rev=\"…\"> receipt\n",
        ),
    ] {
        let server = ScriptedServer::start([post(WAIT, 200, OK), post(MERGE, 200, body)]).await;
        let (_dir, mut cli) = osc(&server.uri());
        check(
            command(&mut cli, &["merge", "P/K"]).await,
            exit,
            stdout,
            stderr,
        );
        server.verify().expect("no merge retries");
    }
}

#[tokio::test]
async fn merge_does_not_retry_a_conflict_or_a_transient_write_failure() {
    for (status, reason) in [(409, "Conflict"), (503, "Service Unavailable")] {
        let server = ScriptedServer::start([
            post(WAIT, 200, OK),
            post(MERGE, status, "<status code='source_service_stale'/>"),
        ])
        .await;
        let (_dir, mut cli) = osc(&server.uri());
        check(
            command(&mut cli, &["merge", "P/K"]).await,
            1,
            "",
            &format!(
                "Server returned an error: HTTP Error {status}: {reason}\n\
                 could not merge service files in project 'P' package 'K'\n"
            ),
        );
        server.verify().expect("only one merge POST");
    }
}

#[tokio::test]
async fn local_aliases_keep_the_upstream_spelling_in_obsolete_warnings() {
    for (alias, warning) in [
        ("r", ""),
        ("mr", ""),
        ("ra", ""),
        (
            "lr",
            "WARNING: Command 'lr' is obsolete, please use 'run' instead.\n",
        ),
        (
            "dr",
            "WARNING: Command 'dr' is obsolete,\n\
             please convert your _service to use 'manual' and then 'manualrun/mr' instead.\n",
        ),
    ] {
        let server = ScriptedServer::start([post(PROJECT_SERVICES, 200, "<services/>")]).await;
        let (dir, mut cli) = osc(&server.uri());
        checkout(&dir, &server.uri());
        check(command(&mut cli, &[alias]).await, 0, "", warning);
        server
            .verify()
            .expect("one project service lookup per alias");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn manual_service_without_a_configured_sandbox_leaves_the_checkout_unchanged() {
    let server = ScriptedServer::start([post(PROJECT_SERVICES, 200, "<services/>")]).await;
    let (dir, mut cli) = osc(&server.uri());
    checkout(&dir, &server.uri());
    let definition = dir.path().join("_service");
    let xml = b"<services><service name='set_version' mode='manual'/></services>";
    std::fs::write(&definition, xml).expect("write _service");
    let generated = dir.path().join("_service:set_version:old");
    std::fs::write(&generated, b"old generated file").expect("write generated fixture");

    check(
        command(&mut cli, &["manualrun", "set_version"]).await,
        1,
        "",
        "*** Error: set OBSR_OSC_SOURCE_SERVICES_IMAGE to a local obsr-source-services image pinned by SHA-256\n",
    );
    assert_eq!(std::fs::read(definition).expect("_service"), xml);
    assert_eq!(
        std::fs::read(generated).expect("existing generated file"),
        b"old generated file"
    );
    assert!(!dir.path().join(".old").exists());
    server.verify().expect("one project service lookup");
}

#[tokio::test]
async fn missing_package_falls_back_to_project_but_missing_project_is_an_error() {
    for fallback_status in [200, 400, 403, 404] {
        let server = ScriptedServer::start([
            post(PROJECT_SERVICES, 404, ""),
            post(FALLBACK, fallback_status, "<services/>"),
        ])
        .await;
        let (dir, mut cli) = osc(&server.uri());
        checkout(&dir, &server.uri());
        let output = command(&mut cli, &["precommit"]).await;
        if fallback_status == 404 {
            check(
                output,
                1,
                "",
                "Server returned an error: HTTP Error 404: Not Found\n",
            );
        } else {
            check(output, 0, "", "");
        }
        server.verify().expect("only one project fallback per 404");
    }
}

#[tokio::test]
async fn oversized_project_plan_is_not_accepted_even_if_its_xml_is_valid() {
    let body = format!("<services/>{}", " ".repeat(MAX_SERVICE_BYTES));
    let server = ScriptedServer::start([post(PROJECT_SERVICES, 200, body)]).await;
    let (dir, mut cli) = osc(&server.uri());
    checkout(&dir, &server.uri());
    check(
        command(&mut cli, &["run"]).await,
        1,
        "",
        "*** Error: source service XML response exceeds the size limit\n",
    );
    server.verify().expect("no retry for an oversized plan");
}

#[tokio::test]
async fn service_help_lists_commands_aliases_and_target_forms_without_requests() {
    let server = ScriptedServer::start([]).await;
    let (_dir, mut cli) = osc(&server.uri());
    let result = command(&mut cli, &["--help"]).await;
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let help = String::from_utf8(result.stdout).expect("help text");
    for expected in [
        "run",
        "precommit",
        "manualrun",
        "disabledrun",
        "localrun",
        "runall",
        "remoterun",
        "wait",
        "merge",
        "alias: r",
        "alias: mr",
        "alias: dr",
        "alias: lr",
        "alias: ra",
        "alias: rr",
        "SOURCE_SERVICE",
        "PROJECT/PACKAGE",
        "OBSR_OSC_SOURCE_SERVICES_IMAGE",
    ] {
        assert!(
            help.contains(expected),
            "missing {expected:?} from:\n{help}"
        );
    }
    server.verify().expect("help does not look up services");
}

#[cfg(unix)]
#[tokio::test]
async fn interrupting_merge_during_wait_never_sends_the_merge_request() {
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Notify;
    use tokio::time::timeout;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let server = MockServer::start().await;
    let waiting = Arc::new(Notify::new());
    let notify = Arc::clone(&waiting);
    Mock::given(method("POST"))
        .and(path("/source/P/K"))
        .and(query_param("cmd", "waitservice"))
        .respond_with(move |_: &Request| {
            notify.notify_one();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_string(OK)
        })
        .mount(&server)
        .await;
    let (_dir, mut cli) = osc(&server.uri());
    let child = cli
        .args(["service", "merge", "P/K"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start osc");
    timeout(Duration::from_secs(5), waiting.notified())
        .await
        .expect("osc sends waitservice");
    let signal = Command::new("kill")
        .args(["-INT", &child.id().expect("osc PID").to_string()])
        .status()
        .await
        .expect("interrupt osc");
    assert!(signal.success());
    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("osc exits on SIGINT")
        .expect("osc result");
    check(output, 130, "", "interrupted!\n");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}
