use std::path::Path;
use std::process::Output;

use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use obsr_osc_core::wc::PackageWc;
use obsr_osc_core::wc::checkout::{CheckoutOptions, init_package, init_project};
use tempfile::TempDir;
use tokio::process::Command;
use url::Url;
use wiremock::matchers::{body_bytes, body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WC_TOKEN: &str = "working-copy-test-token";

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

fn package_working_copy(root: &Path, api: &str) -> PackageWc {
    init_package(
        root,
        &Url::parse(api).expect("working-copy API URL"),
        "P",
        "pkg",
        &CheckoutOptions::default(),
    )
    .expect("initialize package working copy")
}

async fn mount_authenticated_package(server: &MockServer, manifest: &str) {
    for (endpoint, body) in [
        ("/source/P/pkg", manifest),
        (
            "/source/P/pkg/_meta",
            r#"<package name="pkg" project="P"><title/><description/></package>"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(endpoint))
            .and(header("authorization", format!("Bearer {WC_TOKEN}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }
}

async fn assert_no_requests(server: &MockServer) {
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty(),
        "{} unexpectedly received a request",
        server.uri()
    );
}

#[tokio::test]
async fn help_lists_delivered_commands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = osc(&dir).arg("--help").output().await.expect("osc --help");
    success(&output);
    let text = String::from_utf8(output.stdout).expect("UTF-8 help");
    for command in [
        "login",
        "logout",
        "api",
        "service",
        "search",
        "bse",
        "token",
        "scc-policy",
    ] {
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
async fn api_login_and_logout_reject_an_unconfigured_working_copy_origin() {
    let primary = MockServer::start().await;
    let unconfigured = MockServer::start().await;
    let dir = setup(&primary, "");
    let work = dir.path().join("pkg");
    package_working_copy(&work, &unconfigured.uri());
    let command = || {
        let mut command = osc(&dir);
        command
            .current_dir(&work)
            .env("OSC_ACCESS_TOKEN", WC_TOKEN)
            .env("OSC_OIDC_CLIENT_SECRET", "working-copy-test-secret")
            .args([
                "--setopt",
                "allow_http=1",
                "--setopt",
                "http_headers=X-Private: working-copy-test-header",
            ]);
        command
    };

    for args in [&["api", "/public"][..], &["login"][..], &["logout"][..]] {
        let output = command().args(args).output().await.expect("osc command");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(
            stderr.contains("has no configured oscrc host"),
            "{args:?}: {stderr}"
        );
    }
    assert_no_requests(&primary).await;

    Mock::given(method("GET"))
        .and(path("/public"))
        .and(header("authorization", format!("Bearer {WC_TOKEN}")))
        .and(header("x-private", "working-copy-test-header"))
        .respond_with(ResponseTemplate::new(200).set_body_string("primary"))
        .expect(1)
        .mount(&primary)
        .await;
    let output = command()
        .args(["-A", primary.uri().as_str(), "api", "/public"])
        .output()
        .await
        .expect("osc api with explicit primary");
    success(&output);
    assert_eq!(output.stdout, b"primary");
    assert_no_requests(&unconfigured).await;
}

#[tokio::test]
async fn explicit_api_selection_respects_working_copy_boundaries() {
    let primary = MockServer::start().await;
    let other = MockServer::start().await;
    let primary_api = primary.uri();
    let other_api = other.uri();
    let dir = setup(
        &primary,
        &format!(
            "aliases=primary\n\n[{other_api}]\nallow_http=1\noidc_token_store=file\naliases=other\n"
        ),
    );

    let package_dir = dir.path().join("pkg");
    let package = package_working_copy(&package_dir, &primary_api);
    let manifest = r#"<directory name="pkg" rev="1">
<entry name="note" md5="d41d8cd98f00b204e9800998ecf8427e" size="0" mtime="1"/>
</directory>"#;
    package
        .store
        .set_files_raw(manifest.as_bytes())
        .expect("write base manifest");
    let pristine = package.store.sources_get_path("note").expect("source path");
    let note = package_dir.join("note");
    std::fs::write(&pristine, b"").expect("write pristine source");
    std::fs::write(&note, b"local changes\n").expect("modify tracked file");

    let project_dir = dir.path().join("P");
    init_project(
        &project_dir,
        &Url::parse(&primary_api).expect("project API URL"),
        "P",
        &GeneralOptions::default(),
    )
    .expect("initialize project working copy");
    let preserved = [
        package_dir.join(".osc/_apiurl"),
        package_dir.join(".osc/_files"),
        pristine,
        note,
        project_dir.join(".osc/_apiurl"),
        project_dir.join(".osc/_packages"),
    ];
    let before = preserved
        .each_ref()
        .map(|file| std::fs::read(file).expect("read original working copy"));

    let setopt_api = format!("apiurl={other_api}");
    for (cwd, args) in [
        (&package_dir, &["-A", "other", "up"][..]),
        (&package_dir, &["-A", "other", "ci", "-m", "test"][..]),
        (&package_dir, &["--setopt", setopt_api.as_str(), "up"][..]),
        (&project_dir, &["-A", "other", "co", "new-package"][..]),
    ] {
        let output = osc(&dir)
            .current_dir(cwd)
            .args(args)
            .output()
            .await
            .expect("osc with conflicting API URL");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(
            stderr.contains("conflicts with -A/--apiurl")
                && stderr.contains(&primary_api)
                && stderr.contains(&other_api),
            "{args:?}: {stderr}"
        );
    }
    assert_no_requests(&primary).await;
    assert_no_requests(&other).await;
    for (file, original) in preserved.iter().zip(before) {
        assert_eq!(
            std::fs::read(file).expect("read working copy after conflict"),
            original,
            "{} changed after rejection",
            file.display()
        );
    }
    assert!(!project_dir.join("new-package").exists());

    Mock::given(method("GET"))
        .and(path("/source"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"<directory><entry name="OtherProject"/></directory>"#),
        )
        .expect(1)
        .mount(&other)
        .await;
    let listed = osc(&dir)
        .current_dir(&package_dir)
        .args(["-A", "other", "ls"])
        .output()
        .await
        .expect("list from explicit other origin");
    success(&listed);
    assert_eq!(listed.stdout, b"OtherProject\n");
    assert_no_requests(&primary).await;

    mount_authenticated_package(&primary, &manifest.replace("rev=\"1\"", "rev=\"2\"")).await;
    let updated = osc(&dir)
        .current_dir(&package_dir)
        .args(["-A", "primary", "up"])
        .env("OSC_ACCESS_TOKEN", WC_TOKEN)
        .output()
        .await
        .expect("update with matching alias");
    success(&updated);
    let files = std::fs::read_to_string(package_dir.join(".osc/_files")).expect("updated manifest");
    assert!(files.contains("rev=\"2\""), "{files}");
    assert_eq!(
        std::fs::read(package_dir.join("note")).expect("tracked file after update"),
        b"local changes\n"
    );
}

#[tokio::test]
async fn checkout_and_update_trust_sectionless_defaults() {
    let server = MockServer::start().await;
    let api = server.uri();
    mount_authenticated_package(&server, r#"<directory name="pkg" rev="2"/>"#).await;

    for from_env in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        if !from_env {
            std::fs::write(
                dir.path().join("oscrc"),
                format!("[general]\napiurl={api}\n"),
            )
            .expect("write oscrc without a host section");
        }
        let command = || {
            let mut command = osc(&dir);
            command
                .args(["--setopt", "allow_http=1"])
                .env("OSC_ACCESS_TOKEN", WC_TOKEN);
            if from_env {
                command.env("OSC_APIURL", &api).env("OSC_CONFIG", "");
            }
            command
        };

        let checkout = command()
            .args(["co", "-o", "pkg", "P", "pkg"])
            .output()
            .await
            .expect("checkout from default URL");
        success(&checkout);
        let work = dir.path().join("pkg");
        let requests = server.received_requests().await.expect("recorded requests");
        let updated = command()
            .current_dir(work)
            .arg("up")
            .output()
            .await
            .expect("update from default URL");
        success(&updated);
        let after_update = server.received_requests().await.expect("recorded requests");
        assert!(
            after_update[requests.len()..].iter().any(|request| {
                request.url.path() == "/source/P/pkg"
                    && request
                        .headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.strip_prefix("Bearer "))
                        == Some(WC_TOKEN)
            }),
            "update from the default URL (OSC_APIURL set: {from_env}) did not send its bearer"
        );
    }
}

#[tokio::test]
async fn checkout_and_update_accept_both_source_service_flags() {
    const SOURCE: &str = "/source/P/pkg?rev=latest";
    const META: &str = "/source/P/pkg/_meta";
    const PROJECT_SERVICES: &str = "/source/P/pkg?cmd=getprojectservices";
    const RAW: &str = r#"<directory rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"><serviceinfo code="succeeded" xsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/></directory>"#;
    const EXPANDED: &str = r#"<directory rev="3" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><serviceinfo code="succeeded" lsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/><entry name="_service:extract_file:note" md5="5d41402abc4b2a76b9719d911017c592" size="5" mtime="1200000000"/></directory>"#;
    const RESULT: &str = "/source/P/pkg?rev=3&expand=1";
    const FILE: &str = "_service:extract_file:note";
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", META, 200, "<package />"),
        ScriptedStep::new("GET", SOURCE, 200, RAW),
        ScriptedStep::new("GET", RESULT, 200, EXPANDED),
        ScriptedStep::new(
            "GET",
            "/source/P/pkg/_service:extract_file:note?rev=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            200,
            "hello",
        ),
        ScriptedStep::new("GET", META, 200, "<package />"),
        ScriptedStep::new("POST", PROJECT_SERVICES, 200, "<services />"),
        ScriptedStep::new("GET", SOURCE, 200, RAW),
        ScriptedStep::new("GET", RESULT, 200, EXPANDED),
        ScriptedStep::new("GET", META, 200, "<package />"),
        ScriptedStep::new("POST", PROJECT_SERVICES, 200, "<services />"),
    ])
    .await;
    let dir = tempfile::tempdir().expect("tempdir");
    let url = server.uri();
    std::fs::write(
        dir.path().join("oscrc"),
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write oscrc");
    let checkout = osc(&dir)
        .args(["co", "-s", "-S", "-o", "pkg", "P/pkg"])
        .output()
        .await
        .expect("checkout with both flags");
    success(&checkout);
    assert!(
        checkout
            .stdout
            .ends_with(b"At revision 3.\nRunning all source services local\n")
    );
    let root = dir.path().join("pkg");
    let update = osc(&dir)
        .current_dir(&root)
        .args(["up", "-s", "-S"])
        .output()
        .await
        .expect("update with both flags");
    success(&update);
    assert_eq!(
        update.stdout,
        b"At revision 3.\nRunning local source services\n"
    );
    assert_eq!(
        std::fs::read(root.join(FILE)).expect("server service output"),
        b"hello"
    );
    assert!(!root.join(".osc/sources").join(FILE).exists());
    server
        .verify()
        .expect("server results before local services in co and up");
}

#[tokio::test]
async fn explicit_only_checkout_warns_and_update_requires_the_same_selector() {
    let server = MockServer::start().await;
    let api = server.uri();
    let dir = tempfile::tempdir().expect("tempdir");
    mount_authenticated_package(&server, r#"<directory name="pkg" rev="2"/>"#).await;
    let command = || {
        let mut command = osc(&dir);
        command
            .env("OSC_CONFIG", "")
            .env("OSC_ACCESS_TOKEN", WC_TOKEN)
            .args(["--setopt", "allow_http=1"]);
        command
    };

    let checkout = command()
        .args(["-A", api.as_str(), "co", "-o", "pkg", "P", "pkg"])
        .output()
        .await
        .expect("checkout with an explicit-only URL");
    success(&checkout);
    let stderr = String::from_utf8_lossy(&checkout.stderr);
    assert!(
        stderr.contains("Warning:")
            && stderr.contains("later commands in this working copy need -A"),
        "{stderr}"
    );

    let work = dir.path().join("pkg");
    let after_checkout = server.received_requests().await.expect("recorded requests");
    let rejected = command()
        .current_dir(&work)
        .arg("up")
        .output()
        .await
        .expect("update without explicit selection");
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(!rejected.status.success(), "{stderr}");
    assert!(stderr.contains("has no configured oscrc host"), "{stderr}");
    let after_rejection = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        after_rejection.len(),
        after_checkout.len(),
        "update without -A contacted the explicit-only origin"
    );

    let updated = command()
        .current_dir(&work)
        .args(["-A", api.as_str(), "up"])
        .output()
        .await
        .expect("update with the same explicit selector");
    success(&updated);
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
