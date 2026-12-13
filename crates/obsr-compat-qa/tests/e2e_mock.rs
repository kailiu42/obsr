use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const SECRET: &str = "mock-client-secret";
const TOKEN: &str = "mock-access-token";
const ADMIN_TOKEN: &str = "mock-admin-token";
const RPM: &str = "mock-1.0-1.x86_64.rpm";

#[derive(Clone, Copy)]
enum Mode {
    Success,
    FailUpload,
    Unresolvable,
}

#[derive(Clone)]
struct Server {
    origin: String,
    mode: Mode,
    build_polls: Arc<AtomicUsize>,
    smoke_requests: Arc<AtomicUsize>,
    downloads: Arc<AtomicUsize>,
    corrupt_download: Arc<AtomicBool>,
}

async fn respond(State(server): State<Server>, request: Request) -> Response {
    let path = request.uri().path();
    if path == format!("/x86_64/{RPM}") {
        server.downloads.fetch_add(1, Ordering::SeqCst);
        return if server.corrupt_download.load(Ordering::SeqCst) {
            "corrupt"
        } else {
            "abc"
        }
        .into_response();
    }
    if path == "/about" {
        server.smoke_requests.fetch_add(1, Ordering::SeqCst);
        return (
            [(header::CONTENT_TYPE, "application/xml")],
            include_str!("../recordings/upstream/smoke/about/001-about.body.xml"),
        )
            .into_response();
    }
    if path.starts_with("/obsr-e2e:/hello/standard/repodata/") {
        assert!(!request.headers().contains_key(header::AUTHORIZATION));
        return "published metadata".into_response();
    }
    let admin_request = (path == "/configuration" && request.method() == axum::http::Method::PUT)
        || (path.starts_with("/source/") && request.method() == axum::http::Method::DELETE)
        || (path.ends_with("/base.cpio") && request.method() == axum::http::Method::PUT);
    let expected = format!("Bearer {}", if admin_request { ADMIN_TOKEN } else { TOKEN });
    if request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if request.method() == axum::http::Method::DELETE {
        return StatusCode::NOT_FOUND.into_response();
    }
    if path == "/configuration" && request.method() == axum::http::Method::PUT {
        let expected = format!(
            "<configuration><download_url>{}</download_url></configuration>",
            server.origin
        );
        let body = axum::body::to_bytes(request.into_body(), 4096)
            .await
            .expect("configuration");
        return if body == expected {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        }
        .into_response();
    }
    if path.ends_with("/base.cpio") && matches!(server.mode, Mode::FailUpload) {
        return (StatusCode::INTERNAL_SERVER_ERROR, "upload failed").into_response();
    }
    let body = if path == "/source/obsr-e2e:hello/obsr-e2e-hello" {
        "<directory srcmd5=\"abcd\"/>".to_owned()
    } else if path.ends_with("/_jobhistory") {
        "<jobhistlist><jobhist package=\"obsr-e2e-hello\" srcmd5=\"abcd\" code=\"succeeded\"/></jobhistlist>".to_owned()
    } else if path.ends_with("/_result") {
        let poll = server.build_polls.fetch_add(1, Ordering::SeqCst);
        if matches!(server.mode, Mode::Unresolvable) {
            r#"<resultlist><result project="obsr-e2e:hello" repository="standard" arch="x86_64" code="unpublished"><status package="obsr-e2e-hello" code="unresolvable"><details>nothing provides mock-missing</details></status></result></resultlist>"#.to_owned()
        } else {
            let code = match poll {
                0 => "scheduled",
                1 => "building",
                _ => "succeeded",
            };
            format!(
                "<resultlist><result project=\"obsr-e2e:hello\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"obsr-e2e-hello\" code=\"{code}\"/></result></resultlist>"
            )
        }
    } else if path.ends_with("/_repository") {
        format!("<binarylist><binary filename=\"{RPM}\"/></binarylist>")
    } else if path == "/build/obsr-e2e:hello/standard/x86_64/obsr-e2e-hello" {
        "<binarylist><binary filename=\"obsr-e2e-hello-2.0-1.noarch.rpm\"/></binarylist>".to_owned()
    } else if path == "/configuration" {
        format!(
            "<configuration><download_url>{}</download_url></configuration>",
            server.origin
        )
    } else if path.ends_with("/_pubkey") {
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmock\n-----END PGP PUBLIC KEY BLOCK-----\n"
            .to_owned()
    } else {
        "mock artifact".to_owned()
    };
    ([(header::CONTENT_TYPE, "application/xml")], body).into_response()
}

async fn token(body: String) -> Response {
    if ![
        "grant_type=client_credentials",
        "client_id=obsr-ci",
        "client_secret=mock-client-secret",
    ]
    .into_iter()
    .all(|field| body.split('&').any(|part| part == field))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    axum::Json(json!({"access_token": TOKEN, "token_type": "Bearer", "expires_in": 3600}))
        .into_response()
}

async fn server(mode: Mode) -> Result<Server> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let state = Server {
        origin: format!("http://{}", listener.local_addr()?),
        mode,
        build_polls: Arc::new(AtomicUsize::new(0)),
        smoke_requests: Arc::new(AtomicUsize::new(0)),
        downloads: Arc::new(AtomicUsize::new(0)),
        corrupt_download: Arc::new(AtomicBool::new(false)),
    };
    let app = Router::new()
        .route("/token", post(token))
        .route("/{*path}", any(respond))
        .with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock server failed")
    });
    Ok(state)
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &dest)?;
        } else {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn executable(path: &Path, script: &str) -> Result<()> {
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
    report: PathBuf,
    bin: PathBuf,
    cache: PathBuf,
    secret: PathBuf,
    pending: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        let bin = temp.path().join("bin");
        let cache = temp.path().join("cache");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(&cache)?;
        let source = Path::new(env!("CARGO_MANIFEST_DIR"));
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            if entry.file_name() != "e2e" {
                symlink(entry.path(), root.join(entry.file_name()))?;
            }
        }
        copy_tree(&source.join("e2e"), &root.join("e2e"))?;
        executable(
            &root.join("e2e/env.sh"),
            "#!/bin/sh\n[ \"$#\" -eq 2 ] && [ \"$1\" = admin-login ] && [ \"$2\" = \"$MOCK_API\" ] || exit 1\nprintf '%s\\n' mock-admin-token\n",
        )?;
        let base = root.join("e2e/fixtures/base");
        fs::write(
            base.join("rpms.lock"),
            format!(
                "mock-1.0-1.x86_64\tx86_64/{RPM}\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
            ),
        )?;
        fs::create_dir_all(base.join("keys"))?;
        fs::write(base.join("keys/mock.asc"), "mock signing key")?;
        fs::write(cache.join(RPM), b"abc")?;
        let script = r#"#!/bin/sh
case "$0" in
  */python-osc)
    [ -z "${OSC_ACCESS_TOKEN+x}" ] && [ -z "${OSC_OIDC_CLIENT_SECRET+x}" ] || exit 1
    ;;
  *)
    case " $* " in
      *" meta prj "*" -F "*|*" meta prjconf "*" -F "*)
        [ "${OSC_ACCESS_TOKEN:-}" = mock-admin-token ] && [ -z "${OSC_OIDC_CLIENT_SECRET+x}" ] || exit 1
        echo "$OSC_ACCESS_TOKEN" >&2
        ;;
      *)
        [ -z "${OSC_ACCESS_TOKEN+x}" ] && [ "${OSC_OIDC_CLIENT_SECRET:-}" = mock-client-secret ] || exit 1
        ;;
    esac
    ;;
esac
case " $* " in
  *" whois "*) echo obsr-e2e; echo "${OSC_OIDC_CLIENT_SECRET:-} mock-access-token" >&2; [ "${MOCK_FAIL_WHOIS:-0}" != 1 ] ;;
  *" co "*|*" checkout "*) mkdir -p 'obsr-e2e:hello/obsr-e2e-hello' ;;
  *" status "*) if [ ! -f "$HOME/.mock-committed" ]; then printf 'A    hello.sh\nA    obsr-e2e-hello.spec\n'; fi ;;
  *" diff "*) echo 'obsr-e2e-hello.spec changed' ;;
  *" ci "*|*" commit "*) touch "$HOME/.mock-committed" ;;
  *" rbl "*) echo 'Wrote: obsr-e2e-hello-2.0-1.noarch.rpm' ;;
  *) : ;;
esac
"#;
        for name in ["osc", "python-osc"] {
            executable(&bin.join(name), script)?;
        }
        executable(&bin.join("docker"), "#!/bin/sh\nexit 0\n")?;
        executable(
            &bin.join("rpmkeys"),
            "#!/bin/sh\ncase \" $* \" in *' --checksig '*) [ ! -f \"$MOCK_BAD_SIGNATURE\" ] || exit 1;; esac\necho 'signature OK'\n",
        )?;
        executable(&bin.join("cpio"), "#!/bin/sh\nprintf cpio\n")?;
        let secret = temp.path().join("secret");
        let pending = temp.path().join("pending.toml");
        fs::write(&secret, SECRET)?;
        fs::write(&pending, "")?;
        Ok(Self {
            report: temp.path().join("report"),
            _temp: temp,
            root,
            bin,
            cache,
            secret,
            pending,
        })
    }

    fn run(&self, server: &Server, fail_whois: bool) -> Result<Output> {
        self.run_with_args(server, fail_whois, &["--poll-ms", "1"])
    }

    fn run_with_args(
        &self,
        server: &Server,
        fail_whois: bool,
        extra_args: &[&str],
    ) -> Result<Output> {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
            .args(["--root"])
            .arg(&self.root)
            .arg("--report-dir")
            .arg(&self.report)
            .args([
                "e2e",
                "run",
                "--api",
                &server.origin,
                "--download-url",
                &server.origin,
                "--token-url",
                &format!("{}/token", server.origin),
                "--secret-file",
            ])
            .arg(&self.secret)
            .arg("--pending")
            .arg(&self.pending)
            .args(["--engine", "docker", "--osc"])
            .arg(self.bin.join("osc"))
            .arg("--python-osc")
            .arg(self.bin.join("python-osc"))
            .arg("--cache")
            .arg(&self.cache)
            .args(extra_args)
            .env("PATH", path)
            .env("MOCK_FAIL_WHOIS", if fail_whois { "1" } else { "0" })
            .env("MOCK_BAD_SIGNATURE", self.root.join("bad-signature"))
            .env("MOCK_API", &server.origin)
            .env("OBSR_E2E_BASE_REPOSITORY", format!("{}/", server.origin))
            .env_remove("OSC_ACCESS_TOKEN")
            .env_remove("OSC_OIDC_CLIENT_SECRET")
            .env_remove("GITHUB_STEP_SUMMARY")
            .output()
            .context("running e2e command")?;
        if self.report.exists() {
            assert_redacted(&self.report)?;
        }
        Ok(output)
    }

    fn report(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.report.join("report.json"),
        )?)?)
    }
}

fn step<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["steps"]
        .as_array()
        .expect("steps array")
        .iter()
        .find(|step| step["id"] == id)
        .unwrap_or_else(|| panic!("missing step {id}: {report}"))
}

fn status<'a>(report: &'a Value, id: &str) -> &'a str {
    step(report, id)["status"].as_str().expect("step status")
}

fn assert_exit(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains(SECRET) && !text.contains(TOKEN) && !text.contains(ADMIN_TOKEN),
            "credentials leaked in CLI output"
        );
    }
}

fn assert_redacted(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            assert_redacted(&entry.path())?;
        } else {
            let bytes = fs::read(entry.path())?;
            let text = String::from_utf8_lossy(&bytes);
            ensure!(
                !text.contains(SECRET) && !text.contains(TOKEN) && !text.contains(ADMIN_TOKEN),
                "credentials leaked in {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_steps_pass_and_artifacts_are_redacted() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    let output = fixture.run(&server, false)?;
    assert_exit(&output, 0);
    let report = fixture.report()?;
    for step in report["steps"].as_array().context("steps array")? {
        assert_eq!(step["status"], "pass", "unexpected step: {step}");
    }
    assert_eq!(status(&report, "compat.smoke-replay"), "pass");
    assert!(
        server.smoke_requests.load(Ordering::SeqCst) > 0,
        "smoke replay did not request /about"
    );
    assert!(
        server.build_polls.load(Ordering::SeqCst) >= 3,
        "build was not polled through its states"
    );
    assert_redacted(&fixture.report)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_upload_failure_skips_dependents() -> Result<()> {
    let server = server(Mode::FailUpload).await?;
    let fixture = Fixture::new()?;
    fs::write(&fixture.pending, "\"base.upload\" = \"OBSR-124\"\n")?;
    let output = fixture.run(&server, false)?;
    assert_exit(&output, 0);
    let report = fixture.report()?;
    assert_eq!(status(&report, "base.upload"), "xfail");
    assert_eq!(status(&report, "base.ready"), "skipped");
    assert_eq!(status(&report, "build.wait"), "skipped");
    assert_eq!(status(&report, "compat.smoke-replay"), "pass");
    assert_redacted(&fixture.report)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_success_warns_without_failing() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    fs::write(&fixture.pending, "\"base.upload\" = \"OBSR-124\"\n")?;
    let output = fixture.run(&server, false)?;
    assert_exit(&output, 0);
    assert_eq!(status(&fixture.report()?, "base.upload"), "xpass");
    assert!(String::from_utf8_lossy(&output.stderr).contains("::warning::"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_failure_collects_diagnostics() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    let output = fixture.run(&server, true)?;
    assert_exit(&output, 1);
    assert_eq!(status(&fixture.report()?, "osc.whois"), "fail");
    assert!(fixture.report.join("diagnostics.log").is_file());
    assert_redacted(&fixture.report)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unresolvable_build_fails_with_last_result() -> Result<()> {
    let server = server(Mode::Unresolvable).await?;
    let fixture = Fixture::new()?;
    let output = fixture.run_with_args(
        &server,
        false,
        &["--build-timeout-secs", "2", "--poll-ms", "1"],
    )?;
    assert_exit(&output, 1);

    let report = fixture.report()?;
    let build_wait = step(&report, "build.wait");
    assert_eq!(
        build_wait["status"], "fail",
        "unexpected step: {build_wait}"
    );
    let detail = build_wait["detail"].as_str().context("build.wait detail")?;
    assert!(
        detail.contains("build stuck in unresolvable")
            && detail.contains("nothing provides mock-missing"),
        "unexpected build.wait detail: {detail}"
    );
    for id in ["build.log", "build.binaries", "publish.wait"] {
        assert_eq!(status(&report, id), "skipped", "unexpected step: {id}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_download_is_not_cached_and_next_run_recovers() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    fs::remove_file(fixture.cache.join(RPM))?;
    server.corrupt_download.store(true, Ordering::SeqCst);
    assert_exit(&fixture.run(&server, false)?, 1);
    assert_eq!(status(&fixture.report()?, "base.upload"), "fail");
    assert!(!fixture.cache.join(RPM).exists());
    assert_eq!(fs::read_dir(&fixture.cache)?.count(), 0);

    server.corrupt_download.store(false, Ordering::SeqCst);
    assert_exit(&fixture.run(&server, false)?, 0);
    assert_eq!(fs::read(fixture.cache.join(RPM))?, b"abc");
    assert_eq!(server.downloads.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_cache_is_evicted_and_refetched() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    fs::write(fixture.cache.join(RPM), b"corrupt")?;
    assert_exit(&fixture.run(&server, false)?, 0);
    assert_eq!(fs::read(fixture.cache.join(RPM))?, b"abc");
    assert_eq!(server.downloads.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_signature_is_never_cached_and_next_run_recovers() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("bad-signature"), "")?;
    assert_exit(&fixture.run(&server, false)?, 1);
    assert!(!fixture.cache.join(RPM).exists());
    assert_eq!(fs::read_dir(&fixture.cache)?.count(), 0);

    fs::remove_file(fixture.root.join("bad-signature"))?;
    assert_exit(&fixture.run(&server, false)?, 0);
    assert_eq!(fs::read(fixture.cache.join(RPM))?, b"abc");
    assert_eq!(server.downloads.load(Ordering::SeqCst), 2);
    Ok(())
}
