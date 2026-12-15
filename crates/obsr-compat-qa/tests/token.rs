#![cfg(unix)]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use md5::{Digest, Md5};
use tokio::net::TcpListener;

#[path = "../src/checksum.rs"]
mod checksum;

const SECRET: &str = "SentinelTokenCredential9Z8X7";
const SCOPE: &str = "p2-source-token-sentinel";
const SCENARIO: &str = r#"
id = "p2-source/token-sentinel"
token_scope = "p2-source-token-sentinel"

[[setup]]
kind = "http"
name = "clean-initial"
identity = "alice"
request = { method = "GET", path = "/person/alice/token" }
token = { action = "cleanup" }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "create"
identity = "alice"
request = { method = "POST", path = "/person/alice/token" }
token = { action = "create" }
expect = { status = 200 }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "list"
identity = "alice"
request = { method = "GET", path = "/person/alice/token" }
token = { action = "list", state = "fresh" }
expect = { status = 200 }
body = { kind = "xml" }

[[steps]]
kind = "http"
name = "trigger"
identity = "anonymous"
request = { method = "POST", path = "/trigger" }
token = { action = "trigger" }
expect = { status = 200 }
body = { kind = "xml" }

[[teardown]]
kind = "http"
name = "clean-final"
identity = "alice"
request = { method = "GET", path = "/person/alice/token" }
token = { action = "cleanup" }
body = { kind = "xml" }
"#;

#[derive(Clone, Copy, Debug)]
enum Mode {
    Success,
    InvalidCreation,
    InvalidTrigger,
    MalformedRejection,
    Oversize,
}

fn creation_xml() -> String {
    format!(
        "<status code=\"ok\"><data name=\"token\">{SECRET}</data><data name=\"id\">17</data></status>"
    )
}

fn create_fixture(root: &Path, address: std::net::SocketAddr) -> Result<()> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    for directory in [
        "upstream/api/compat",
        "scenarios/p2-source",
        "targets",
        "tools",
        "tmp",
    ] {
        fs::create_dir_all(root.join(directory))?;
    }
    for name in [
        "upstream/UPSTREAM_REF",
        "upstream/api/tokenlist.rng",
        "upstream/api/status.rng",
        "upstream/api/compat/token-create.rng",
        "upstream/api/obs.rng",
    ] {
        fs::copy(source.join(name), root.join(name))?;
    }
    fs::write(root.join("schema-catalog.toml"), "[schemas]\n")?;
    fs::write(root.join("known-differences.toml"), "")?;
    fs::write(
        root.join("scenarios/p2-source/token-sentinel.toml"),
        SCENARIO,
    )?;
    fs::write(
        root.join("targets/upstream.toml"),
        format!(
            "base_url = 'http://{address}'\n[identities.alice]\nauth = 'anonymous'\n\
             [identities.anonymous]\nauth = 'anonymous'\n"
        ),
    )?;
    let wrapper = root.join("tools/xmllint");
    // A validator that ever passes the secret-bearing document by file fails this test,
    // even if that file is deleted afterward.
    fs::write(
        &wrapper,
        "#!/bin/sh\nfor last do :; done\n[ \"$last\" = '-' ] || exit 35\n\
         PATH=$TOKEN_TEST_PATH\nexport PATH\nexec xmllint \"$@\"\n",
    )?;
    fs::set_permissions(wrapper, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn assert_no_secret(bytes: &[u8], forbidden: &[&[u8]]) -> Result<()> {
    ensure!(
        forbidden
            .iter()
            .all(|secret| !bytes.windows(secret.len()).any(|part| part == *secret)),
        "token secret or raw secret digest escaped"
    );
    Ok(())
}

fn scan_artifacts(directory: &Path, forbidden: &[&[u8]]) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            scan_artifacts(&entry.path(), forbidden)?;
        } else {
            assert_no_secret(&fs::read(entry.path())?, forbidden)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn token_recording_never_writes_credentials_or_digests_even_on_failure() -> Result<()> {
    for mode in [
        Mode::Success,
        Mode::InvalidCreation,
        Mode::InvalidTrigger,
        Mode::MalformedRejection,
        Mode::Oversize,
    ] {
        let root = tempfile::tempdir()?;
        let active = Arc::new(AtomicBool::new(false));
        let attempts = Arc::new(AtomicUsize::new(0));
        let list = Arc::clone(&active);
        let create = Arc::clone(&active);
        let revoke = Arc::clone(&active);
        let trigger = Arc::clone(&attempts);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        create_fixture(root.path(), listener.local_addr()?)?;
        let app = Router::new()
            .route(
                "/person/alice/token",
                get(move || async move {
                    let xml = if list.load(Ordering::SeqCst) {
                        format!(
                            "<directory count=\"1\"><entry id=\"17\" string=\"{SECRET}\" \
                             description=\"{SCOPE}\" kind=\"runservice\" enabled=\"true\" \
                             triggered_at=\"\"/></directory>"
                        )
                    } else {
                        "<directory count=\"0\"/>".to_owned()
                    };
                    ([("content-type", "text/xml")], xml)
                })
                .post(move || async move {
                    create.store(true, Ordering::SeqCst);
                    let mut xml = creation_xml();
                    if matches!(mode, Mode::InvalidCreation) {
                        xml = xml.replace("</status>", "<summary><unexpected/></summary></status>");
                    }
                    ([("content-type", "text/xml")], xml)
                }),
            )
            .route(
                "/person/alice/token/17",
                delete(move || async move {
                    revoke.store(false, Ordering::SeqCst);
                    ([("content-type", "text/xml")], "<status code=\"ok\"/>")
                }),
            )
            .route(
                "/trigger",
                post(move |headers: HeaderMap| async move {
                    let expected = format!("Token {SECRET}");
                    if headers.get("authorization").map(|value| value.as_bytes())
                        != Some(expected.as_bytes())
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    trigger.fetch_add(1, Ordering::SeqCst);
                    match mode {
                        Mode::InvalidTrigger => (
                            [("content-type", "text/xml")],
                            format!(
                                "<status code=\"ok\"><unexpected>{SECRET}</unexpected></status>"
                            ),
                        )
                            .into_response(),
                        Mode::Success | Mode::InvalidCreation => (
                            [("content-type", "text/xml"), ("x-gitlab-token", SECRET)],
                            format!("<status code=\"ok\"><summary>{SECRET}</summary></status>"),
                        )
                            .into_response(),
                        Mode::MalformedRejection => (
                            StatusCode::FORBIDDEN,
                            [
                                ("content-type", "text/xml"),
                                ("x-opensuse-errorcode", "invalid_token"),
                            ],
                            format!("<status code=\"invalid_token\">{SECRET}<"),
                        )
                            .into_response(),
                        Mode::Oversize => (
                            [("content-type", "text/xml")],
                            format!("{SECRET}{}", "x".repeat(65536)),
                        )
                            .into_response(),
                    }
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let fixture = root.path().to_path_buf();
        let output = tokio::task::spawn_blocking(move || {
            let old_path = env::var_os("PATH").context("missing PATH")?;
            let path = env::join_paths(
                std::iter::once(fixture.join("tools")).chain(env::split_paths(&old_path)),
            )?;
            Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
                .current_dir(&fixture)
                .args([
                    "--root",
                    ".",
                    "--report-dir",
                    "report",
                    "record",
                    "--target",
                    "upstream",
                    "--suite",
                    "p2-source/token-sentinel",
                    "--out",
                    "recordings",
                ])
                .env("OBSR_COMPAT_TOKEN_ORACLE", "1")
                .env("TMPDIR", fixture.join("tmp"))
                .env("TOKEN_TEST_PATH", old_path)
                .env("PATH", path)
                .env_remove("GITHUB_STEP_SUMMARY")
                .output()
                .context("running sentinel scenario")
        })
        .await??;
        server.abort();

        let secret_md5 = checksum::lowercase_hex(&Md5::digest(SECRET));
        let raw_md5 = checksum::lowercase_hex(&Md5::digest(creation_xml()));
        let forbidden = [SECRET.as_bytes(), secret_md5.as_bytes(), raw_md5.as_bytes()];
        assert_no_secret(&output.stdout, &forbidden)?;
        assert_no_secret(&output.stderr, &forbidden)?;
        scan_artifacts(root.path(), &forbidden)?;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            usize::from(!matches!(mode, Mode::InvalidCreation)),
            "{mode:?}"
        );
        let expected_schema = match mode {
            Mode::InvalidCreation => Some("compat/token-create.rng"),
            Mode::InvalidTrigger => Some("status.rng"),
            _ => None,
        };
        if let Some(schema) = expected_schema {
            ensure!(
                String::from_utf8_lossy(&output.stdout)
                    .contains(&format!("token response does not match {schema}")),
                "missing schema rejection for {mode:?}"
            );
        }
        assert!(!active.load(Ordering::SeqCst), "{mode:?}");
        let success = matches!(mode, Mode::Success);
        assert_eq!(
            output.status.code(),
            Some(if success { 0 } else { 2 }),
            "{mode:?}"
        );
        assert_eq!(
            root.path()
                .join("recordings/p2-source/token-sentinel/manifest.json")
                .is_file(),
            success,
            "{mode:?}"
        );
    }
    Ok(())
}
