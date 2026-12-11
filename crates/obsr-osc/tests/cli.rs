use std::path::Path;
use std::process::Output;

use tempfile::TempDir;
use tokio::process::Command;
use wiremock::matchers::{body_bytes, body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn osc(dir: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .env_clear()
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .kill_on_drop(true);
    command
}

fn setup(server: &MockServer, extra: &str) -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = server.uri();
    std::fs::write(
        dir.path().join("oscrc"),
        format!("[general]\napiurl={root}\n[{root}]\nallow_http=1\noidc_token_store=file\n{extra}"),
    )
    .expect("write oscrc");
    dir
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn help_lists_delivered_commands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = osc(&dir).arg("--help").output().await.expect("osc --help");
    success(&output);
    let text = String::from_utf8(output.stdout).expect("UTF-8 help");
    for command in ["login", "logout", "api"] {
        assert!(
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(command))
        );
    }
}

#[tokio::test]
async fn api_streams_binary_upload_download_and_redacts_debug() {
    let server = MockServer::start().await;
    let dir = setup(&server, "");
    let input = dir.path().join("input");
    let bytes = [0, 127, 10, 255, 2];
    std::fs::write(&input, bytes).expect("write upload");
    Mock::given(method("GET"))
        .and(path("/read"))
        .and(header("accept", "application/xml"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/write"))
        .and(header("content-type", "application/xml; charset=utf-8"))
        .and(body_bytes(bytes))
        .and(header("x-private", "secret-test-header"))
        .and(header("authorization", "Bearer secret-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"stored"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/text"))
        .and(body_bytes("hello & goodbye".as_bytes()))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let got = osc(&dir)
        .args(["api", "read"])
        .output()
        .await
        .expect("osc GET");
    success(&got);
    assert_eq!(got.stdout, bytes);
    let put = osc(&dir)
        .args(["api", "-f"])
        .arg(&input)
        .args([
            "-a",
            "X-Private",
            "secret-test-header",
            "/write?key=secret-test-query",
            "--http-full-debug",
        ])
        .env("OSC_ACCESS_TOKEN", "secret-test-token")
        .output()
        .await
        .expect("osc file PUT");
    success(&put);
    assert_eq!(put.stdout, b"stored");
    let debug = String::from_utf8(put.stderr).expect("UTF-8 stderr");
    assert!(debug.contains("sending OBS request"));
    for secret in [
        "secret-test-header",
        "secret-test-query",
        "secret-test-token",
    ] {
        assert!(!debug.contains(secret));
    }
    let put = osc(&dir)
        .args(["api", "-m", "PUT", "-d", "hello & goodbye", "/text"])
        .output()
        .await
        .expect("osc text PUT");
    success(&put);
}

#[tokio::test]
async fn api_ignores_blank_auth_environment_credentials() {
    let server = MockServer::start().await;
    let dir = setup(&server, "");
    Mock::given(method("GET"))
        .and(path("/public"))
        .and(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_string("anonymous"))
        .expect(1)
        .mount(&server)
        .await;
    let output = osc(&dir)
        .args(["api", "/public"])
        .env("OSC_ACCESS_TOKEN", "")
        .env("OSC_OIDC_CLIENT_SECRET", " ")
        .output()
        .await
        .expect("osc api with blank credentials");
    success(&output);
    assert_eq!(output.stdout, b"anonymous");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for warning in [
        "ignoring empty OSC_ACCESS_TOKEN",
        "ignoring empty OSC_OIDC_CLIENT_SECRET",
    ] {
        assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    }
}

#[tokio::test]
async fn api_and_login_reject_invalid_access_token_without_network_requests() {
    let server = MockServer::start().await;
    let dir = setup(&server, "");
    for args in [&["api", "/x"][..], &["login"][..]] {
        let output = osc(&dir)
            .args(args)
            .env("OSC_ACCESS_TOKEN", "bad token")
            .output()
            .await
            .expect("osc with invalid access token");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(
            stderr.contains("OSC_ACCESS_TOKEN is not a valid credential; correct or unset it"),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("bad token"), "{args:?}: {stderr}");
        assert!(
            server
                .received_requests()
                .await
                .expect("server history")
                .is_empty(),
            "{args:?} unexpectedly sent a request"
        );
    }
}

#[tokio::test]
async fn api_xml_404_uses_upstream_diagnostic_and_exit_code() {
    let server = MockServer::start().await;
    let dir = setup(&server, "");
    Mock::given(path("/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<status code="unknown_package"><summary>No such package</summary></status>"#,
        ))
        .expect(1)
        .mount(&server)
        .await;
    let output = osc(&dir)
        .args(["api", "/missing"])
        .output()
        .await
        .expect("osc error response");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
        "Server returned an error: HTTP Error 404: Not Found\nNo such package\n"
    );
}

#[tokio::test]
async fn client_credentials_replays_a_streamed_upload_once_after_discovery() {
    let server = MockServer::start().await;
    let root = server.uri();
    let dir = setup(&server, "");
    let upload = dir.path().join("input");
    std::fs::write(&upload, b"original file contents").expect("write upload");
    let issuer = format!("{root}/idp");
    Mock::given(method("PUT"))
        .and(path("/write"))
        .and(body_bytes(b"original file contents"))
        .and(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!(r#"Bearer realm="obsr", resource_metadata="{root}/metadata""#),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "resource": root, "authorization_servers": [issuer],
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/idp/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": issuer, "token_endpoint": format!("{root}/token"),
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "Bearer", "access_token": "machine-session", "expires_in": 900,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/write"))
        .and(body_bytes(b"original file contents"))
        .and(header("authorization", "Bearer machine-session"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"accepted"))
        .expect(1)
        .mount(&server)
        .await;
    let result = osc(&dir)
        .args(["api", "--file"])
        .arg(&upload)
        .arg("/write")
        .env("OSC_OIDC_CLIENT_SECRET", "local-machine-test-secret")
        .output()
        .await
        .expect("osc API with client credentials");
    success(&result);
    assert_eq!(result.stdout, b"accepted");
    assert!(!dir.path().join("state/osc/tokens").exists());
}

#[tokio::test]
async fn global_ci_token_is_not_forwarded_to_a_secondary_configured_origin() {
    let primary = MockServer::start().await;
    let secondary = MockServer::start().await;
    let dir = setup(
        &primary,
        &format!(
            "\n[{}]\nallow_http=1\noidc_token_store=file\n",
            secondary.uri()
        ),
    );
    Mock::given(path("/public"))
        .and(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_string("anonymous"))
        .expect(1)
        .mount(&secondary)
        .await;
    let result = osc(&dir)
        .arg("api")
        .arg(format!("{}/public", secondary.uri()))
        .env("OSC_ACCESS_TOKEN", "primary-api-only")
        .output()
        .await
        .expect("osc API with an absolute URL");
    success(&result);
    assert_eq!(result.stdout, b"anonymous");
}

#[tokio::test]
async fn update_resolves_each_working_copy_without_forwarding_the_active_token() {
    let primary = MockServer::start().await;
    let secondary = MockServer::start().await;
    let unconfigured = MockServer::start().await;
    let dir = setup(
        &primary,
        &format!(
            "\n[{}]\nallow_http=1\noidc_token_store=file\n",
            secondary.uri()
        ),
    );
    for (package, api) in [
        ("first", primary.uri()),
        ("second", secondary.uri()),
        ("third", unconfigured.uri()),
    ] {
        let store = dir.path().join(package).join(".osc");
        std::fs::create_dir_all(store.join("sources")).expect("initialize source cache");
        for (name, contents) in [
            ("_project", "P\n".into()),
            ("_package", format!("{package}\n")),
            ("_apiurl", format!("{api}\n")),
            ("_osclib_version", "2.0\n".into()),
            (
                "_files",
                format!("<directory name=\"{package}\" rev=\"1\" />\n"),
            ),
        ] {
            std::fs::write(store.join(name), contents).expect("write working copy");
        }
    }
    for (server, package, authorization) in [
        (&primary, "first", Some("Bearer primary-api-only")),
        (&secondary, "second", None),
    ] {
        let files = format!("/source/P/{package}");
        let meta = format!("{files}/_meta");
        let origin = move |request: &wiremock::Request| {
            request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                == authorization
        };
        Mock::given(method("GET"))
            .and(path(files))
            .and(origin)
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("<directory name=\"{package}\" rev=\"2\" />")),
            )
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(meta))
            .and(origin)
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "<package name=\"{package}\" project=\"P\"><title/><description/></package>"
            )))
            .expect(1)
            .mount(server)
            .await;
    }
    let result = osc(&dir)
        .args(["up", "first", "second", "third"])
        .env("OSC_ACCESS_TOKEN", "primary-api-only")
        .output()
        .await
        .expect("update three working copies");
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("has no configured oscrc host"));
    for package in ["first", "second"] {
        let manifest = std::fs::read_to_string(dir.path().join(package).join(".osc/_files"))
            .expect("read updated manifest");
        assert!(manifest.contains("rev=\"2\""), "{manifest}");
    }
    assert!(
        unconfigured
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn noninteractive_login_is_reused_by_api_and_logout_revokes_it() {
    let server = MockServer::start().await;
    let root = server.uri();
    let dir = setup(&server, &format!("oidc_issuer={root}/idp\n"));
    Mock::given(path("/idp/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": format!("{root}/idp"),
            "device_authorization_endpoint": format!("{root}/device"),
            "token_endpoint": format!("{root}/token"),
            "revocation_endpoint": format!("{root}/revoke"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "only-for-polling",
            "user_code": "CLI-1234",
            "verification_uri": format!("{root}/verify"),
            "verification_uri_complete": format!("{root}/verify?user_code=CLI-1234"),
            "expires_in": 30,
            "interval": 1,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("device_code=only-for-polling"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "Bearer", "access_token": "access-test-session",
            "refresh_token": "refresh-test-session", "expires_in": 900,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/authenticated"))
        .and(header("authorization", "Bearer access-test-session"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"authorized"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .and(body_string_contains("token=refresh-test-session"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let login = osc(&dir)
        .args(["login", "--qr"])
        .env("OSC_ACCESS_TOKEN", "")
        .env("OSC_OIDC_CLIENT_SECRET", " ")
        .output()
        .await
        .expect("osc login");
    success(&login);
    assert!(String::from_utf8_lossy(&login.stdout).contains("Issuer:"));
    let instructions = String::from_utf8_lossy(&login.stderr);
    assert!(instructions.contains("CLI-1234"));
    assert!(instructions.contains('█'));
    let read = osc(&dir)
        .args(["api", "/authenticated"])
        .env("OSC_ACCESS_TOKEN", "")
        .env("OSC_OIDC_CLIENT_SECRET", " ")
        .output()
        .await
        .expect("osc api with stored token");
    success(&read);
    assert_eq!(read.stdout, b"authorized");
    assert_eq!(token_count(dir.path()), 1);
    let out = osc(&dir).arg("logout").output().await.expect("osc logout");
    success(&out);
    assert_eq!(token_count(dir.path()), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn interrupt_cancels_device_login_with_exit_130() {
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, BufReader};

    let server = MockServer::start().await;
    let root = server.uri();
    let dir = setup(&server, &format!("oidc_issuer={root}/idp\n"));
    Mock::given(path("/idp/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": format!("{root}/idp"),
            "device_authorization_endpoint": format!("{root}/device"),
            "token_endpoint": format!("{root}/token"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "not-for-display",
            "user_code": "WAIT-1234",
            "verification_uri": format!("{root}/verify"),
            "expires_in": 600, "interval": 300,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let mut child = osc(&dir)
        .arg("login")
        .stderr(Stdio::piped())
        .spawn()
        .expect("start osc login");
    let mut lines = BufReader::new(child.stderr.take().expect("stderr pipe")).lines();
    let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("login prints its device instructions")
        .expect("read stderr")
        .expect("device instructions");
    assert!(line.contains("WAIT-1234"), "{line}");
    let interrupt = Command::new("kill")
        .args(["-INT", &child.id().expect("osc PID").to_string()])
        .status()
        .await
        .expect("send SIGINT");
    assert!(interrupt.success());
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("login cancelled")
        .expect("osc exit status");
    assert_eq!(status.code(), Some(130));
}

fn token_count(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("state/osc/tokens"))
        .expect("token directory")
        .filter(|entry| {
            entry
                .as_ref()
                .expect("token entry")
                .path()
                .extension()
                .is_some_and(|ext| ext == "json")
        })
        .count()
}

#[cfg(unix)]
#[tokio::test]
async fn api_edit_puts_edited_file_and_only_emits_final_response() {
    let server = MockServer::start().await;
    let dir = setup(&server, "");
    Mock::given(method("GET"))
        .and(path("/edit"))
        .respond_with(ResponseTemplate::new(200).set_body_string("before\n"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/edit"))
        .and(body_bytes(b"before\nafter\n"))
        .respond_with(ResponseTemplate::new(200).set_body_string("saved"))
        .expect(1)
        .mount(&server)
        .await;
    let output = osc(&dir)
        .args(["api", "-e", "/edit"])
        .env(
            "EDITOR",
            r#"/bin/sh -c 'printf "after\n" >> "$1"' osc-editor"#,
        )
        .output()
        .await
        .expect("osc api -e");
    success(&output);
    assert_eq!(output.stdout, b"saved");
}

#[cfg(unix)]
#[tokio::test]
async fn api_edit_does_not_upload_unchanged_input_without_confirmation() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt as _;

    let server = MockServer::start().await;
    let dir = setup(&server, "");
    Mock::given(method("GET"))
        .and(path("/unchanged"))
        .respond_with(ResponseTemplate::new(200).set_body_string("initial\n"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/unchanged"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let mut child = osc(&dir)
        .args(["api", "-e", "/unchanged"])
        .env("EDITOR", "/bin/true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start osc api");
    child
        .stdin
        .take()
        .expect("child stdin")
        .write_all(b"a\n")
        .await
        .expect("abort unchanged edit");
    let output = child.wait_with_output().await.expect("osc result");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("a)bort, c)ontinue, e)dit"));
}
