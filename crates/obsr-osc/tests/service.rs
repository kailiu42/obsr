use std::process::Output;

use obsr_model::service::MAX_SERVICE_BYTES;
use obsr_model::xml::directory::DirectoryRevision;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use obsr_osc_core::wc::PackageWc;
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
const BASE_MANIFEST: &str = concat!(
    r#"<directory name="K" rev="1" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">"#,
    r#"<entry name="_service" md5="53b4f5c97c7a2122b964e5182c8325a2" size="11" mtime="1234567890"/>"#,
    "</directory>",
);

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

fn tracked_service(dir: &TempDir, api: &str, xml: &str) -> PackageWc {
    checkout(dir, api);
    let package = PackageWc::open(dir.path()).expect("open package checkout");
    package
        .store
        .set_files_raw(BASE_MANIFEST.as_bytes())
        .expect("track _service at revision 1");
    let pristine = package
        .store
        .sources_get_path("_service")
        .expect("pristine _service path");
    std::fs::write(pristine, "<services/>").expect("write pristine _service");
    std::fs::write(dir.path().join("_service"), xml).expect("modify tracked _service");
    package
}

fn latest_revision() -> ScriptedStep {
    ScriptedStep::new("GET", "/source/P/K?rev=latest", 200, BASE_MANIFEST)
}

async fn commit(osc: &mut Command, args: &[&str]) -> Output {
    osc.env(
        "OSC_ACCESS_TOKEN",
        "e30.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJhbGljZSJ9.signature",
    )
    .args(["commit", "-m", "Update service"])
    .args(args)
    .output()
    .await
    .expect("run osc commit")
}

fn assert_revision(package: &PackageWc, expected: &str) {
    let manifest = package.store.files().expect("working copy manifest");
    assert_eq!(
        manifest.rev,
        Some(DirectoryRevision::Revision(
            expected.to_owned().try_into().expect("fixture revision"),
        )),
    );
}

async fn commit_service_xml(xml: &str, md5: &str, args: &[&str], project_lookup: bool) {
    let filelist = format!(r#"<directory><entry name="_service" md5="{md5}" /></directory>"#);
    let committed = format!(
        r#"<directory name="K" rev="2" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><entry name="_service" md5="{md5}" size="{}" mtime="1234567890"/></directory>"#,
        xml.len(),
    );
    let server = ScriptedServer::start(
        [latest_revision()]
            .into_iter()
            .chain(project_lookup.then(|| post(PROJECT_SERVICES, 200, "<services/>")))
            .chain([
                post(
                    "/source/P/K?withvalidate=1&cmd=commitfilelist&user=alice&comment=Update+service",
                    200,
                    r#"<directory error="missing"><entry name="_service"/></directory>"#,
                )
                .with_body(&filelist, true),
                ScriptedStep::new("PUT", "/source/P/K/_service?rev=repository", 200, OK)
                    .with_body(xml, false),
                post(
                    "/source/P/K?cmd=commitfilelist&user=alice&comment=Update+service",
                    200,
                    committed,
                )
                .with_body(&filelist, true),
                ScriptedStep::new(
                    "GET",
                    "/source/P/K/_meta",
                    200,
                    r#"<package name="K" project="P"><title/><description/></package>"#,
                ),
            ]),
    )
    .await;
    let (dir, mut cli) = osc(&server.uri());
    let package = tracked_service(&dir, &server.uri(), xml);

    let output = commit(&mut cli, args).await;
    server.verify().expect("ordered commit protocol");
    check(
        output,
        0,
        "Sending    _service\nTransmitting file data .\nCommitted revision 2.\n",
        "",
    );
    assert_revision(&package, "2");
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
async fn commit_skips_manual_disabled_and_buildtime_services() {
    let xml = concat!(
        "<services>",
        "<service name='unknown-manual' mode='manual'/>",
        "<service name='unknown-disabled' mode='disabled'/>",
        "<service name='tar' mode='buildtime'/>",
        "<service name='recompress' mode='buildtime'>",
        "<param name='compression'>zst</param><param name='file'>*.tar</param>",
        "</service>",
        "</services>",
    );
    commit_service_xml(xml, "867586e4b02e807fa546d78fb26ab169", &[], true).await;
}

#[tokio::test]
async fn commit_rejects_unknown_localonly_service_unless_local_services_are_skipped() {
    let xml = "<services><service name='unknown-local' mode='localonly'/></services>";
    let server = ScriptedServer::start([
        latest_revision(),
        post(PROJECT_SERVICES, 200, "<services/>"),
    ])
    .await;
    let (dir, mut cli) = osc(&server.uri());
    let package = tracked_service(&dir, &server.uri(), xml);

    check(
        commit(&mut cli, &[]).await,
        1,
        "",
        "unsupported source service\n",
    );
    server.verify().expect("no commit negotiation or upload");
    assert_revision(&package, "1");

    commit_service_xml(
        xml,
        "a58952c55234271f50b95e466ea8cb2b",
        &["--noservice"],
        false,
    )
    .await;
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
async fn missing_package_falls_back_once_and_accepts_an_empty_project_plan() {
    let server = ScriptedServer::start([
        post(PROJECT_SERVICES, 404, "")
            .with_response_header("X-Opensuse-Errorcode", "unknown_package"),
        post(FALLBACK, 200, "<services/>"),
    ])
    .await;
    let (dir, mut cli) = osc(&server.uri());
    checkout(&dir, &server.uri());
    check(command(&mut cli, &["precommit"]).await, 0, "", "");
    server.verify().expect("exactly one project fallback");
}

#[tokio::test]
async fn project_service_lookup_errors_are_reported_without_running_local_services() {
    let errors = [
        (400, "unknown_package", "Bad Request"),
        (403, "permission_denied", "Forbidden"),
        (404, "", "Not Found"),
        (404, "unrecognized", "Not Found"),
        (404, "unknown_project", "Not Found"),
    ];
    for path in [PROJECT_SERVICES, FALLBACK] {
        let fallback_only = [(404, "unknown_package", "Not Found")];
        let cases = if path == FALLBACK {
            &fallback_only[..]
        } else {
            &[][..]
        };
        for (status, label, reason) in errors.into_iter().chain(cases.iter().copied()) {
            let mut steps = Vec::new();
            if path == FALLBACK {
                steps.push(
                    post(PROJECT_SERVICES, 404, "")
                        .with_response_header("X-Opensuse-Errorcode", "unknown_package"),
                );
            }
            let mut failure = post(path, status, "");
            if !label.is_empty() {
                failure = failure.with_response_header("X-Opensuse-Errorcode", label);
            }
            steps.push(failure);
            let server = ScriptedServer::start(steps).await;
            let (dir, mut cli) = osc(&server.uri());
            let xml = "<services><service name='set_version' mode='localonly'/></services>";
            let package = tracked_service(&dir, &server.uri(), xml);
            let generated = dir.path().join("_service:set_version:old");
            std::fs::write(&generated, b"previous result").expect("write prior service result");

            check(
                command(&mut cli, &["precommit"]).await,
                1,
                "",
                &format!("Server returned an error: HTTP Error {status}: {reason}\n"),
            );
            server.verify().expect("only the expected lookup requests");
            assert_eq!(
                package.store.files_raw().expect("working manifest"),
                BASE_MANIFEST.as_bytes()
            );
            assert_eq!(
                std::fs::read_to_string(dir.path().join("_service")).expect("local service"),
                xml
            );
            assert_eq!(
                std::fs::read(generated).expect("prior result"),
                b"previous result"
            );
            assert!(!dir.path().join(".old").exists());
        }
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
