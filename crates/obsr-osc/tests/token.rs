use std::process::{Output, Stdio};

use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const MANAGEMENT: &str = "/person/alice/token";
const OIDC: &str = "e30.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJhbGljZSJ9.signature";
const SECRET: &str = "synthetic-operation-secret-used-only-in-token-tests";
const OK: &str = r#"<status code="ok"/>"#;

fn sandbox(server: &MockServer) -> TempDir {
    let dir = tempfile::tempdir().expect("temporary working directory");
    let api = server.uri();
    std::fs::write(
        dir.path().join("oscrc"),
        format!(
            "[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\n\
             http_retries=2\nhttp_headers=Cookie: configured-cookie\n"
        ),
    )
    .expect("write oscrc");
    dir
}

fn token_command(dir: &TempDir, oidc: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("OSC_ACCESS_TOKEN", oidc)
        .env("RUST_LOG", "obsr_osc_core=trace")
        .current_dir(dir.path())
        .arg("token")
        .args(args)
        .kill_on_drop(true);
    command
}

async fn invoke(dir: &TempDir, oidc: &str, args: &[&str]) -> Output {
    token_command(dir, oidc, args)
        .output()
        .await
        .expect("run osc token")
}

async fn invoke_stdin(dir: &TempDir, args: &[&str], input: &[u8]) -> Output {
    let mut child = token_command(dir, OIDC, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn osc token");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    #[cfg(target_os = "linux")]
    for entry in ["cmdline", "environ"] {
        let pid = child.id().expect("osc pid");
        let bytes = std::fs::read(format!("/proc/{pid}/{entry}")).expect("read process metadata");
        assert!(
            !bytes
                .windows(SECRET.len())
                .any(|part| part == SECRET.as_bytes())
        );
    }
    stdin.write_all(input).await.expect("write token to pipe");
    drop(stdin);
    child.wait_with_output().await.expect("wait for osc token")
}

async fn respond(server: &MockServer, verb: &str, route: &str, response: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn requests(server: &MockServer, expected_count: usize) -> Vec<Request> {
    let requests = server.received_requests().await.expect("request history");
    assert_eq!(requests.len(), expected_count, "unexpected request count");
    requests
}

fn header_equals(request: &Request, name: &str, value: &str) -> bool {
    let mut values = request.headers.get_all(name).iter();
    values.next().and_then(|actual| actual.to_str().ok()) == Some(value) && values.next().is_none()
}

fn assert_trigger(request: &Request, query: Option<&str>) {
    assert_trigger_with_secret(request, query, SECRET);
}

fn assert_trigger_with_secret(request: &Request, query: Option<&str>, secret: &str) {
    assert!(request.method.as_str() == "POST", "wrong trigger method");
    assert!(request.url.path() == "/trigger", "wrong trigger path");
    assert!(request.url.query() == query, "wrong trigger query");
    assert!(
        header_equals(request, "authorization", &format!("Token {secret}")),
        "wrong trigger credential"
    );
    assert!(
        header_equals(request, "content-type", "application/octet-stream"),
        "wrong content type"
    );
    assert!(
        !request.headers.contains_key("cookie"),
        "configured cookie was forwarded"
    );
    assert!(request.body.is_empty(), "trigger sent an unexpected body");
}

fn assert_safe(output: &Output) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(SECRET),
            "output disclosed the operation credential"
        );
        assert!(!text.contains(OIDC), "output disclosed the OIDC credential");
    }
}

#[tokio::test]
async fn token_management_uses_oidc_and_only_creation_displays_the_secret() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    let creation = format!(
        r#"<status code="ok" origin="{SECRET}"><summary>{SECRET}</summary>
           <data name="token">{SECRET}</data><data name="id">17</data></status>"#
    );
    let list = format!(
        r#"<directory count="2">
            <entry id="17" kind="release" string="{SECRET}" description="release key" enabled="false"
                   project="P" package="pkg" triggered_at="2026-01-01 12:00:00 UTC"/>
            <entry id="18" kind="runservice" string="********" description="{SECRET}"/>
           </directory>"#
    );
    respond(
        &server,
        "POST",
        MANAGEMENT,
        ResponseTemplate::new(200).set_body_string(creation),
    )
    .await;
    respond(
        &server,
        "GET",
        MANAGEMENT,
        ResponseTemplate::new(200).set_body_string(list),
    )
    .await;
    respond(
        &server,
        "DELETE",
        "/person/alice/token/17",
        ResponseTemplate::new(200).set_body_string(OK),
    )
    .await;

    let create = invoke(&dir, OIDC, &["--create", "--operation", "release", "P/pkg"]).await;
    assert!(create.status.success(), "create failed");
    let stdout = String::from_utf8_lossy(&create.stdout);
    assert_eq!(stdout.matches(SECRET).count(), 1, "incorrect secret count");
    assert!(stdout.contains("ID: 17"), "create omitted the token ID");
    assert!(
        !String::from_utf8_lossy(&create.stderr).contains(SECRET),
        "create logged the credential"
    );
    assert!(
        !stdout.contains(OIDC),
        "create displayed the OIDC credential"
    );

    let list = invoke(&dir, OIDC, &[]).await;
    assert!(list.status.success(), "list failed");
    assert_safe(&list);
    let stdout = String::from_utf8_lossy(&list.stdout);
    for expected in [
        "ID: 17",
        "String: ********",
        "release",
        "release key",
        "Enabled: false",
        "pkg",
        "12:00:00 UTC",
        "ID: 18",
    ] {
        assert!(stdout.contains(expected), "list omitted {expected}");
    }

    let delete = invoke(&dir, OIDC, &["--delete", "17"]).await;
    assert!(delete.status.success(), "delete failed");
    assert_safe(&delete);
    let requests = requests(&server, 3).await;
    for request in &requests {
        assert!(
            header_equals(request, "authorization", &format!("Bearer {OIDC}")),
            "management request omitted OIDC authentication"
        );
        assert!(
            request.body.is_empty(),
            "unexpected management request body"
        );
    }
    assert!(
        requests[0].url.query() == Some("cmd=create&operation=release&project=P&package=pkg"),
        "incorrect token binding query"
    );
    assert!(
        requests[1..]
            .iter()
            .all(|request| request.url.query().is_none())
    );
}

#[tokio::test]
async fn token_create_requires_explicit_supported_operation_and_complete_binding() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    for args in [
        &["--create"][..],
        &["--create", "--operation", "workflow"],
        &["--create", "--operation", "rebuild", "P"],
        &["--delete", "0"],
        &["--delete", "not-an-id"],
    ] {
        let output = invoke(&dir, OIDC, args).await;
        assert!(
            !output.status.success(),
            "invalid token arguments succeeded"
        );
        assert_safe(&output);
    }
    requests(&server, 0).await;
}

#[tokio::test]
async fn token_create_omits_unbound_selectors_and_sanitizes_failed_receipts() {
    for (status, code) in [(403, "change_userinfo_no_permission"), (200, "ok")] {
        let server = MockServer::start().await;
        let dir = sandbox(&server);
        // Even with an "ok" status, this is not a complete creation receipt.
        let body = format!(
            r#"<status code="{code}"><summary>{SECRET}</summary><data name="token">{SECRET}</data></status>"#
        );
        respond(
            &server,
            "POST",
            MANAGEMENT,
            ResponseTemplate::new(status)
                .insert_header("x-opensuse-errorcode", SECRET)
                .set_body_string(body),
        )
        .await;
        let output = invoke(&dir, OIDC, &["-c", "-o", "runservice"]).await;
        assert!(
            !output.status.success(),
            "invalid creation receipt was accepted"
        );
        assert!(output.stdout.is_empty(), "failed create wrote a receipt");
        assert_safe(&output);
        let requests = requests(&server, 1).await;
        assert!(
            requests[0].url.query() == Some("cmd=create&operation=runservice"),
            "unbound create sent a package selector"
        );
    }
}

#[tokio::test]
async fn token_trigger_rejects_project_only_and_ignores_oidc_for_package_rebuild() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    let success = format!(r#"<status code="ok"><summary>published {SECRET}</summary></status>"#);
    respond(
        &server,
        "POST",
        "/trigger",
        ResponseTemplate::new(200).set_body_string(success),
    )
    .await;

    let project_only = invoke(&dir, "", &["--trigger", SECRET, "P"]).await;
    assert_eq!(project_only.status.code(), Some(2));
    assert!(project_only.stdout.is_empty());
    assert_safe(&project_only);
    requests(&server, 0).await;

    let output = invoke(
        &dir,
        "invalid oidc credential",
        &[
            "--trigger",
            SECRET,
            "P",
            "pkg",
            "--repo",
            "standard",
            "--arch",
            "x86_64",
        ],
    )
    .await;
    assert!(output.status.success(), "trigger failed without OIDC");
    assert_safe(&output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Trigger accepted by the server; this does not confirm publication.\n"
    );
    let requests = requests(&server, 1).await;
    assert_trigger(
        &requests[0],
        Some("project=P&package=pkg&repository=standard&architecture=x86_64"),
    );
}

#[tokio::test]
async fn token_trigger_accepts_hyphen_prefixed_credentials_without_leaking_them() {
    for (flag, secret) in [
        ("--trigger", "-synthetic-operation-credential"),
        ("--trigger", "--synthetic-operation-credential"),
        ("-t", "--another-synthetic-operation-credential"),
    ] {
        let server = MockServer::start().await;
        let dir = sandbox(&server);
        let receipt = format!(r#"<status code="ok"><summary>{secret}</summary></status>"#);
        respond(
            &server,
            "POST",
            "/trigger",
            ResponseTemplate::new(200).set_body_string(receipt),
        )
        .await;
        let output = invoke(&dir, OIDC, &["--http-full-debug", flag, secret]).await;
        assert_eq!(output.status.code(), Some(0));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        assert_safe(&output);
        let sent = requests(&server, 1).await;
        assert_trigger_with_secret(&sent[0], None, secret);
    }
}

#[tokio::test]
async fn token_trigger_accepts_operation_hint_without_sending_it() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    respond(
        &server,
        "POST",
        "/trigger",
        ResponseTemplate::new(200).set_body_string(OK),
    )
    .await;
    for operation in ["rebuild", "runservice", "release"] {
        let output = invoke(
            &dir,
            OIDC,
            &["--trigger", SECRET, "--operation", operation, "P", "pkg"],
        )
        .await;
        assert_eq!(output.status.code(), Some(0), "{operation}");
        assert_safe(&output);
    }
    for request in requests(&server, 3).await {
        assert_trigger(&request, Some("project=P&package=pkg"));
    }
}

#[tokio::test]
async fn token_trigger_omits_bindings_and_release_targets_unless_supplied() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    respond(
        &server,
        "POST",
        "/trigger",
        ResponseTemplate::new(200).set_body_string(OK),
    )
    .await;

    let bound = invoke(&dir, "", &["--trigger", SECRET]).await;
    assert!(bound.status.success(), "bound trigger failed");
    assert_safe(&bound);
    let release = invoke(
        &dir,
        "",
        &[
            "--trigger",
            SECRET,
            "P",
            "pkg:flavor",
            "--repo",
            "source",
            "--target-project",
            "Dest",
            "--target-repo",
            "release",
        ],
    )
    .await;
    assert!(release.status.success(), "release dispatch failed");
    assert_safe(&release);
    let requests = requests(&server, 2).await;
    assert_trigger(&requests[0], None);
    assert_trigger(
        &requests[1],
        Some(
            "project=P&package=pkg%3Aflavor&repository=source&targetproject=Dest&targetrepository=release",
        ),
    );
}

#[tokio::test]
async fn token_trigger_reports_safe_server_denials_without_resending() {
    // Revocation and binding mismatch deliberately have the same wire error.
    for (case, status, code, extra, query) in [
        ("disabled", 403, "not_enabled_token", &[][..], None),
        ("revoked", 403, "invalid_token", &[][..], None),
        (
            "binding mismatch",
            403,
            "invalid_token",
            &["Other/pkg"],
            Some("project=Other&package=pkg"),
        ),
        ("missing package", 400, "missing_parameter", &[][..], None),
        (
            "no release targets",
            404,
            "no_release_target_found",
            &[][..],
            None,
        ),
        (
            "unsupported release tag",
            400,
            "unsupported",
            &["--set-release", "tag"],
            Some("setrelease=tag"),
        ),
        ("unavailable", 503, "tokens_unavailable", &[][..], None),
    ] {
        let server = MockServer::start().await;
        let dir = sandbox(&server);
        let body = format!(
            r#"<status code="{code}"><summary>{SECRET}</summary><details>{SECRET}</details></status>"#
        );
        respond(
            &server,
            "POST",
            "/trigger",
            ResponseTemplate::new(status)
                .insert_header("x-opensuse-errorcode", code)
                .set_body_string(body),
        )
        .await;

        let mut args = vec!["--trigger", SECRET];
        args.extend_from_slice(extra);
        let output = invoke(&dir, OIDC, &args).await;
        assert!(!output.status.success(), "{case} unexpectedly succeeded");
        assert!(output.stdout.is_empty(), "{case} printed a success receipt");
        assert_safe(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&status.to_string()),
            "{case} omitted HTTP status"
        );
        assert!(stderr.contains(code), "{case} omitted safe OBS error code");
        let requests = requests(&server, 1).await;
        assert_trigger(&requests[0], query);
    }
}

#[tokio::test]
async fn token_trigger_does_not_follow_redirects_or_replay_unauthorized_requests() {
    for status in [302, 307, 401] {
        let server = MockServer::start().await;
        let external = MockServer::start().await;
        let dir = sandbox(&server);
        let location = if status == 302 {
            format!("/redirected?secret={SECRET}")
        } else {
            format!("{}/redirected?secret={SECRET}", external.uri())
        };
        let body = format!(r#"<status code="{SECRET}"><summary>{SECRET}</summary></status>"#);
        respond(
            &server,
            "POST",
            "/trigger",
            ResponseTemplate::new(status)
                .insert_header("location", location)
                .insert_header("x-opensuse-errorcode", SECRET)
                .insert_header("www-authenticate", format!(r#"Bearer realm="{SECRET}""#))
                .set_body_string(body),
        )
        .await;

        let output = invoke(&dir, OIDC, &["--trigger", SECRET]).await;
        assert!(
            !output.status.success(),
            "HTTP {status} unexpectedly succeeded"
        );
        assert_safe(&output);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&status.to_string()),
            "HTTP status was lost"
        );
        let sent = requests(&server, 1).await;
        assert_trigger(&sent[0], None);
        requests(&external, 0).await;
    }
}

#[tokio::test]
async fn token_trigger_rejects_display_mask_and_never_echoes_malformed_receipts() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    let masked = invoke(&dir, "", &["--trigger", "********"]).await;
    assert!(!masked.status.success(), "display mask was accepted");
    assert!(!String::from_utf8_lossy(&masked.stderr).contains("********"));
    requests(&server, 0).await;

    let reflected = format!(r#"<{SECRET} code="ok"/>"#);
    respond(
        &server,
        "POST",
        "/trigger",
        ResponseTemplate::new(200).set_body_string(reflected),
    )
    .await;
    let output = invoke(&dir, "", &["--trigger", SECRET]).await;
    assert!(
        !output.status.success(),
        "a non-status receipt was accepted"
    );
    assert_safe(&output);
    let requests = requests(&server, 1).await;
    assert_trigger(&requests[0], None);
}

#[tokio::test]
async fn token_trigger_stdin_sends_only_the_token_and_native_selectors() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    let config = dir.path().join("oscrc");
    let original_config = std::fs::read(&config).expect("read oscrc");
    respond(
        &server,
        "POST",
        "/trigger",
        ResponseTemplate::new(200).set_body_string(OK),
    )
    .await;

    let hyphen = format!("-{SECRET}");
    let boundary = format!("{SECRET:->4096}");
    for (secret, ending) in [(&hyphen, ""), (&hyphen, "\n"), (&boundary, "\r\n")] {
        let input = format!("{secret}{ending}");
        let output = invoke_stdin(
            &dir,
            &["--trigger-stdin", "P", "pkg", "--repo", "source"],
            input.as_bytes(),
        )
        .await;
        assert_eq!(output.status.code(), Some(0));
        assert_safe(&output);
    }
    let sent = requests(&server, 3).await;
    for (request, secret) in sent.iter().zip([&hyphen, &hyphen, &boundary]) {
        assert_trigger_with_secret(
            request,
            Some("project=P&package=pkg&repository=source"),
            secret,
        );
    }
    assert!(std::fs::read(&config).expect("read oscrc") == original_config);
    assert!(!dir.path().join("state").exists());
}

#[tokio::test]
async fn token_trigger_stdin_rejects_invalid_input_without_sending_or_echoing() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    for input in [
        String::new(),
        "\r\n".into(),
        "********".into(),
        format!(" {SECRET}"),
        format!("{SECRET}\t"),
        format!("{SECRET}\r"),
        format!("{SECRET}\0"),
        format!("{SECRET}é"),
        format!("{SECRET}\n\n"),
        format!("{SECRET}\nother"),
        format!("{SECRET:->4097}\r\n"),
    ] {
        let output = invoke_stdin(&dir, &["--trigger-stdin"], input.as_bytes()).await;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_safe(&output);
    }
    requests(&server, 0).await;
}

#[tokio::test]
async fn token_trigger_stdin_validates_arguments_before_waiting_for_eof() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    for extra in [
        &["--trigger", "legacy"][..],
        &["--create"],
        &["--delete", "1"],
        &["P"],
    ] {
        let mut args = vec!["--trigger-stdin"];
        args.extend(extra);
        let mut child = token_command(&dir, OIDC, &args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn osc token");
        let stdin = child.stdin.take().expect("stdin pipe");
        let output =
            tokio::time::timeout(std::time::Duration::from_secs(5), child.wait_with_output())
                .await
                .expect("invalid arguments must not wait for stdin EOF")
                .expect("wait for osc token");
        drop(stdin);
        assert_eq!(output.status.code(), Some(2));
        assert_safe(&output);
    }
    requests(&server, 0).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn token_trigger_stdin_reports_read_failure_without_a_request() {
    let server = MockServer::start().await;
    let dir = sandbox(&server);
    let unreadable = std::fs::File::open(dir.path()).expect("open directory");
    let output = token_command(&dir, OIDC, &["--trigger-stdin"])
        .stdin(Stdio::from(unreadable))
        .output()
        .await
        .expect("run osc token");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("could not read the operation token from stdin")
    );
    assert_safe(&output);
    requests(&server, 0).await;
}

#[tokio::test]
async fn token_trigger_stdin_keeps_reflected_credentials_out_of_diagnostics() {
    for status in [200, 302, 401] {
        let server = MockServer::start().await;
        let external = MockServer::start().await;
        let dir = sandbox(&server);
        respond(
            &server,
            "POST",
            "/trigger",
            ResponseTemplate::new(status)
                .insert_header("location", format!("{}/?token={SECRET}", external.uri()))
                .insert_header("x-opensuse-errorcode", SECRET)
                .set_body_string(format!("<{SECRET}/>")),
        )
        .await;
        let output = invoke_stdin(&dir, &["--trigger-stdin"], SECRET.as_bytes()).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_safe(&output);
        assert_trigger(&requests(&server, 1).await[0], None);
        requests(&external, 0).await;
    }
}
