use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use roxmltree::Document;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

const SECRET: &str = "mock-client-secret";
const TOKEN: &str = "mock-access-token";
const ADMIN_TOKEN: &str = "mock-admin-token";
const RPM: &str = "mock-1.0-1.x86_64.rpm";
const SECOND_RPM: &str = "another-1.0-1.noarch.rpm";
const MISSING_RPM_PATH: &str = "/mirror/missing.rpm";
const SEED_PROJECT: &str = "quickstart-test:repo";
const SEED_DOWNLOAD_URL: &str = "https://download.example.test/packages";
const CLI_TIMEOUT: Duration = Duration::from_secs(10);
const SPEC: &str = include_str!("../e2e/fixtures/hello/obsr-e2e-hello.spec");

#[derive(Clone, Copy)]
enum Mode {
    Success,
    FailUpload,
    StaleSourceSpec,
    Unresolvable,
    MissingRpmAfterRedirect,
    SeedArchive,
    SeedFallback,
}

#[derive(Clone)]
struct Server {
    origin: String,
    mode: Mode,
    build_polls: Arc<AtomicUsize>,
    smoke_requests: Arc<AtomicUsize>,
    readonly_log_requests: Arc<AtomicUsize>,
    downloads: Arc<AtomicUsize>,
    corrupt_download: Arc<AtomicBool>,
    seed_requests: Arc<Mutex<Vec<(Method, String)>>>,
}

async fn respond(State(server): State<Server>, request: Request) -> Response {
    let path = request.uri().path();
    let authorization = request.headers().get(header::AUTHORIZATION);
    if matches!(server.mode, Mode::MissingRpmAfterRedirect) && path == MISSING_RPM_PATH {
        assert!(authorization.is_none());
        return StatusCode::NOT_FOUND.into_response();
    }
    let rpm = if path.strip_prefix("/x86_64/") == Some(RPM) {
        Some("abc")
    } else if path.strip_prefix("/noarch/") == Some(SECOND_RPM) {
        Some("hello")
    } else {
        None
    };
    if let Some(contents) = rpm {
        assert!(authorization.is_none());
        server.downloads.fetch_add(1, Ordering::SeqCst);
        if matches!(server.mode, Mode::MissingRpmAfterRedirect) {
            return (
                StatusCode::FOUND,
                [(header::LOCATION, MISSING_RPM_PATH)],
                "",
            )
                .into_response();
        }
        return if server.corrupt_download.load(Ordering::SeqCst) {
            "corrupt"
        } else {
            contents
        }
        .into_response();
    }
    if matches!(server.mode, Mode::SeedArchive | Mode::SeedFallback) {
        return respond_seed(&server, request).await;
    }
    let bearer = authorization
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if path == "/about" {
        if authorization.is_none() {
            server.smoke_requests.fetch_add(1, Ordering::SeqCst);
        } else if bearer != Some(TOKEN) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        return (
            [(header::CONTENT_TYPE, "application/xml")],
            include_str!("../recordings/upstream/smoke/about/001-about.body.xml"),
        )
            .into_response();
    }
    if path.starts_with("/obsr-e2e:/hello/standard/repodata/") {
        assert!(authorization.is_none());
        return "published metadata".into_response();
    }
    let admin_request = (path == "/configuration" && request.method() == axum::http::Method::PUT)
        || (path.starts_with("/source/") && request.method() == axum::http::Method::DELETE)
        || (path.ends_with("/base.cpio") && request.method() == axum::http::Method::PUT);
    if bearer != Some(if admin_request { ADMIN_TOKEN } else { TOKEN }) {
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
    let body = if request.method() == Method::GET && path == "/source" {
        r#"<directory><entry name="obsr-e2e:hello"/></directory>"#.to_owned()
    } else if request.method() == Method::GET && path == "/source/obsr-e2e:hello" {
        r#"<directory><entry name="obsr-e2e-hello"/></directory>"#.to_owned()
    } else if path == "/source/obsr-e2e:hello/obsr-e2e-hello" {
        r#"<directory name="obsr-e2e-hello" rev="2" srcmd5="abcd"><entry name="hello.sh"/><entry name="obsr-e2e-hello.spec"/></directory>"#.to_owned()
    } else if path == "/source/obsr-e2e:hello/_meta" {
        include_str!("../e2e/fixtures/meta/hello.xml").to_owned()
    } else if path == "/source/obsr-e2e:hello/obsr-e2e-hello/_meta" {
        include_str!("../e2e/fixtures/meta/package.xml").to_owned()
    } else if path == "/source/obsr-e2e:hello/obsr-e2e-hello/obsr-e2e-hello.spec" {
        return if matches!(server.mode, Mode::StaleSourceSpec) {
            SPEC.into_response()
        } else {
            SPEC.replace("Version:        1.0", "Version:        2.0")
                .into_response()
        };
    } else if path == "/source/obsr-e2e:hello/obsr-e2e-hello/_history" {
        r#"<revisionlist><revision rev="1"><comment>Add hello package</comment></revision><revision rev="2"><comment>Update hello to 2.0</comment></revision></revisionlist>"#.to_owned()
    } else if path == "/build/obsr-e2e:hello/standard/x86_64/obsr-e2e-hello/_log" {
        match request.uri().query() {
            Some("nostream=1&last=1") => {
                server.readonly_log_requests.fetch_add(1, Ordering::SeqCst);
            }
            Some("nostream=1") => {}
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
        return "Wrote: obsr-e2e-hello-2.0-1.noarch.rpm\n".into_response();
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

fn seed_build_path() -> String {
    format!("/build/{SEED_PROJECT}/standard/x86_64/_repository")
}

fn valid_seed_meta(body: &[u8]) -> bool {
    let Some(document) = std::str::from_utf8(body)
        .ok()
        .and_then(|xml| Document::parse(xml).ok())
    else {
        return false;
    };
    let project = document.root_element();
    project.has_tag_name("project")
        && project.attribute("name") == Some(SEED_PROJECT)
        && project.children().any(|node| {
            node.has_tag_name("person")
                && node.attribute("userid") == Some("admin")
                && node.attribute("role") == Some("maintainer")
        })
        && project.children().any(|node| {
            node.has_tag_name("repository")
                && node.attribute("name") == Some("standard")
                && node
                    .children()
                    .any(|arch| arch.has_tag_name("arch") && arch.text() == Some("x86_64"))
        })
}

async fn respond_seed(server: &Server, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    server
        .seed_requests
        .lock()
        .expect("seed request log")
        .push((parts.method.clone(), path.to_owned()));
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        != Some(ADMIN_TOKEN)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let build_path = seed_build_path();
    if parts.method == Method::GET && path == build_path {
        let poll = server.build_polls.fetch_add(1, Ordering::SeqCst);
        let binaries = if matches!(server.mode, Mode::SeedArchive) && poll == 0 {
            format!("<binary filename=\"{RPM}\"/>")
        } else {
            format!("<binary filename=\"{RPM}\"/><binary filename=\"{SECOND_RPM}\"/>")
        };
        return (
            [(header::CONTENT_TYPE, "application/xml")],
            format!("<binarylist>{binaries}</binarylist>"),
        )
            .into_response();
    }
    if parts.method != Method::PUT {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let body = axum::body::to_bytes(body, 4096)
        .await
        .expect("seed request body");
    let archive_path = format!("{build_path}/base.cpio");
    let valid = if path == "/configuration" {
        std::str::from_utf8(&body)
            .ok()
            .and_then(|xml| Document::parse(xml).ok())
            .is_some_and(|document| {
                let root = document.root_element();
                root.has_tag_name("configuration")
                    && root.children().any(|node| {
                        node.has_tag_name("download_url") && node.text() == Some(SEED_DOWNLOAD_URL)
                    })
            })
    } else if path == format!("/source/{SEED_PROJECT}/_meta") {
        valid_seed_meta(&body)
    } else if path == format!("/source/{SEED_PROJECT}/_config") {
        body.as_ref() == include_bytes!("../e2e/fixtures/base/prjconf")
    } else if path == archive_path {
        body.as_ref() == mock_archive().as_slice()
    } else if path == format!("{build_path}/{RPM}") {
        body.as_ref() == b"abc"
    } else if path == format!("{build_path}/{SECOND_RPM}") {
        body.as_ref() == b"hello"
    } else {
        false
    };
    if !valid {
        StatusCode::BAD_REQUEST
    } else if path == archive_path && matches!(server.mode, Mode::SeedFallback) {
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    } else {
        StatusCode::OK
    }
    .into_response()
}

fn mock_archive() -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, contents) in [
        (RPM, &b"abc"[..]),
        (SECOND_RPM, &b"hello"[..]),
        ("TRAILER!!!", &b""[..]),
    ] {
        let size = contents.len();
        let name_size = name.len() + 1;
        write!(
            archive,
            "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{name_size:08x}00000000{name}\0",
        )
        .expect("writing a mock archive to a Vec");
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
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
        readonly_log_requests: Arc::new(AtomicUsize::new(0)),
        downloads: Arc::new(AtomicUsize::new(0)),
        corrupt_download: Arc::new(AtomicBool::new(false)),
        seed_requests: Arc::new(Mutex::new(Vec::new())),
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
            r#"#!/bin/sh
[ "$2" = "$MOCK_API" ] || exit 1
case "$1" in
  admin-login)
    [ "$#" -eq 2 ] || exit 1
    printf '%s\n' mock-admin-token
    ;;
  allow-containers)
    [ "$#" -eq 3 ] && [ "$3" = 'obsr-e2e:hello' ] || exit 1
    : > "$MOCK_CONTAINER_POLICY"
    ;;
  *) exit 1 ;;
esac
"#,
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
[ "$1" = --config ] && grep -Fxq "apiurl = $MOCK_API" "$2" || exit 1
shift 2
case " $* " in
  *" meta prj "*" -F "*|*" meta prjconf "*" -F "*)
    [ "${OSC_ACCESS_TOKEN:-}" = mock-admin-token ] && [ -z "${OSC_OIDC_CLIENT_SECRET+x}" ] || exit 1
    echo "$OSC_ACCESS_TOKEN" >&2
    ;;
  *)
    [ -z "${OSC_ACCESS_TOKEN+x}" ] && [ "${OSC_OIDC_CLIENT_SECRET:-}" = mock-client-secret ] || exit 1
    ;;
esac
case " $* " in
  *" whois "*) echo obsr-e2e; echo "${OSC_OIDC_CLIENT_SECRET:-} mock-access-token" >&2; [ "${MOCK_FAIL_WHOIS:-0}" != 1 ] ;;
  *" co "*|*" checkout "*)
    [ -f "$MOCK_CONTAINER_POLICY" ] || exit 1
    mkdir -p 'obsr-e2e:hello/obsr-e2e-hello'
    ;;
  *" status "*)
    case "$PWD" in
      */frozen-wc) printf '?    binary\nA    toadd1\n?    toadd2\n' ;;
      *) if [ ! -f "$HOME/.mock-committed" ]; then printf 'A    hello.sh\nA    obsr-e2e-hello.spec\n'; fi ;;
    esac
    ;;
  *" diff "*) echo 'obsr-e2e-hello.spec changed' ;;
  *" ci "*|*" commit "*)
    if [ -f "$HOME/.mock-committed" ]; then
      mkdir -p .osc/sources
      printf '%s\n' "$MOCK_API" > .osc/_apiurl
      printf '2.0\n' > .osc/_osclib_version
      printf 'obsr-e2e:hello\n' > .osc/_project
      printf 'obsr-e2e-hello\n' > .osc/_package
      {
        printf '<directory rev="2">\n'
        for name in obsr-e2e-hello.spec hello.sh; do
          cp "$name" .osc/sources/
          digest=$(md5sum "$name")
          printf '<entry name="%s" md5="%s"/>\n' "$name" "${digest%% *}"
        done
        printf '</directory>\n'
      } > .osc/_files
    else
      touch "$HOME/.mock-committed"
    fi
    ;;
  " results obsr-e2e:hello obsr-e2e-hello ") printf '%s\n' 'standard x86_64 obsr-e2e-hello succeeded' ;;
  *" rbl "*) echo 'Wrote: obsr-e2e-hello-2.0-1.noarch.rpm' ;;
  *) : ;;
esac
"#;
        executable(&bin.join("osc"), script)?;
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

    fn seed_archive(&self) -> Result<PathBuf> {
        let lock = self.root.join("e2e/fixtures/base/rpms.lock");
        writeln!(
            fs::OpenOptions::new().append(true).open(lock)?,
            "another-1.0-1.noarch\tnoarch/{SECOND_RPM}\t2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )?;
        let archive = self.root.join("mock.cpio");
        fs::write(&archive, mock_archive())?;
        Ok(archive)
    }

    fn base_cli(&self, subcommand: &str) -> tokio::process::Command {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"));
        command
            .arg("--root")
            .arg(&self.root)
            .args(["e2e", subcommand])
            .env("PATH", path)
            .env("MOCK_BAD_SIGNATURE", self.root.join("bad-signature"))
            .kill_on_drop(true);
        command
    }

    fn seed_cli(&self, server: &Server, archive: &Path) -> tokio::process::Command {
        let mut command = self.base_cli("seed-base");
        command
            .args([
                "--api",
                &server.origin,
                "--download-url",
                SEED_DOWNLOAD_URL,
                "--project",
                SEED_PROJECT,
                "--admin-token-stdin",
                "--poll-ms",
                "1",
                "--archive",
            ])
            .arg(archive);
        command
    }

    async fn seed(&self, server: &Server, archive: &Path) -> Result<Output> {
        let mut child = self
            .seed_cli(server, archive)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().context("seed token stdin")?;
        stdin.write_all(ADMIN_TOKEN.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        drop(stdin);
        tokio::time::timeout(CLI_TIMEOUT, child.wait_with_output())
            .await
            .context("timed out waiting for seed-base")?
            .context("waiting for seed-base")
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
        let container_policy = self.root.join("container-policy");
        if container_policy.exists() {
            fs::remove_file(&container_policy)?;
        }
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
            .arg("--cache")
            .arg(&self.cache)
            .args(extra_args)
            .env("PATH", path)
            .env("MOCK_FAIL_WHOIS", if fail_whois { "1" } else { "0" })
            .env("MOCK_BAD_SIGNATURE", self.root.join("bad-signature"))
            .env("MOCK_API", &server.origin)
            .env("MOCK_CONTAINER_POLICY", container_policy)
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

#[test]
fn pod_worker_rejects_api_outside_the_managed_cluster() -> Result<()> {
    let fixture = Fixture::new()?;
    let work = tempfile::tempdir()?;
    fs::write(work.path().join("mode"), "userns")?;
    fs::write(
        work.path().join("deploy.env"),
        "API_URL=https://api.qa-pod-worker.localhost:8443\n\
         BUILD_NAMESPACE=obsr-build-jobs\nPOD_WORKER_DEPLOYMENT=obsr-pod-worker\nDISK_OVERHEAD_MIB=512\n",
    )?;
    let url = "https://outside.example.test";
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .args(["--root"])
        .arg(&fixture.root)
        .args(["e2e", "run", "--scenario", "pod-worker"])
        .env("OBSR_QA_POD_WORK", work.path())
        .args([
            "--api",
            url,
            "--download-url",
            url,
            "--token-url",
            url,
            "--ca",
        ])
        .arg(&fixture.secret)
        .arg("--secret-file")
        .arg(&fixture.secret)
        .output()?;
    assert_exit(&output, 2);
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("API differs from the disposable Pod worker deployment")
    );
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
    assert_eq!(status(&report, "source.readonly"), "pass");
    assert_eq!(status(&report, "build.readonly"), "pass");
    assert_eq!(status(&report, "build.log"), "pass");
    assert_eq!(status(&report, "compat.smoke-replay"), "pass");
    assert!(
        server.smoke_requests.load(Ordering::SeqCst) > 0,
        "smoke replay did not request /about"
    );
    assert!(
        server.build_polls.load(Ordering::SeqCst) >= 4,
        "build results were not read after polling through the build states"
    );
    assert_eq!(server.readonly_log_requests.load(Ordering::SeqCst), 1);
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
    assert_eq!(status(&report, "build.readonly"), "skipped");
    assert_eq!(status(&report, "source.readonly"), "pass");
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
async fn stale_source_after_commit_fails_readonly_check() -> Result<()> {
    let server = server(Mode::StaleSourceSpec).await?;
    let fixture = Fixture::new()?;
    assert_exit(&fixture.run(&server, false)?, 1);
    let report = fixture.report()?;
    assert_eq!(status(&report, "osc.checkout-commit"), "pass");
    assert_eq!(status(&report, "source.readonly"), "fail");
    assert_eq!(status(&report, "build.wait"), "pass");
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
    assert_eq!(status(&report, "source.readonly"), "pass");
    for id in [
        "build.readonly",
        "build.log",
        "build.binaries",
        "publish.wait",
    ] {
        assert_eq!(status(&report, id), "skipped", "unexpected step: {id}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_rpm_after_redirect_reports_final_url_and_leaves_cache_empty() -> Result<()> {
    let server = server(Mode::MissingRpmAfterRedirect).await?;
    let fixture = Fixture::new()?;
    fs::remove_file(fixture.cache.join(RPM))?;

    assert_exit(&fixture.run(&server, false)?, 1);
    let report = fixture.report()?;
    let upload = step(&report, "base.upload");
    assert_eq!(upload["status"], "fail", "unexpected step: {upload}");
    let detail = upload["detail"].as_str().context("base.upload detail")?;
    let final_url = format!("{}{MISSING_RPM_PATH}", server.origin);
    assert!(
        detail.contains(&final_url),
        "expected final URL {final_url} in base.upload failure: {detail}"
    );
    assert_eq!(fs::read_dir(&fixture.cache)?.count(), 0);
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

#[tokio::test]
async fn base_archive_downloads_and_packages_verified_rpms() -> Result<()> {
    let server = server(Mode::Success).await?;
    let fixture = Fixture::new()?;
    let input_archive = fixture.seed_archive()?;
    let output_archive = fixture.root.join("base.cpio");
    fs::remove_file(fixture.cache.join(RPM))?;
    executable(
        &fixture.bin.join("cpio"),
        &format!(
            r#"#!/bin/sh
set -eu
IFS= read -r first
IFS= read -r second
[ "$first" = '{RPM}' ] && [ "$second" = '{SECOND_RPM}' ] || exit 1
if IFS= read -r extra; then exit 1; fi
[ "$(cat "$first")" = abc ]
[ "$(cat "$second")" = hello ]
cat "$MOCK_ARCHIVE"
"#
        ),
    )?;
    let mut command = fixture.base_cli("base-archive");
    command
        .arg("--cache")
        .arg(&fixture.cache)
        .arg("--out")
        .arg(&output_archive)
        .env("MOCK_ARCHIVE", input_archive)
        .env("OBSR_E2E_BASE_REPOSITORY", format!("{}/", server.origin));

    server.corrupt_download.store(true, Ordering::SeqCst);
    let output = tokio::time::timeout(CLI_TIMEOUT, command.output()).await??;
    assert_exit(&output, 2);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("sha256 mismatch"),
        "unexpected failure: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output_archive.exists(),
        "published an archive after a bad download"
    );

    server.corrupt_download.store(false, Ordering::SeqCst);
    assert_exit(
        &tokio::time::timeout(CLI_TIMEOUT, command.output()).await??,
        0,
    );
    assert_eq!(fs::read(fixture.cache.join(RPM))?, b"abc");
    assert_eq!(fs::read(fixture.cache.join(SECOND_RPM))?, b"hello");
    assert_eq!(fs::read(output_archive)?, mock_archive());
    assert_eq!(server.downloads.load(Ordering::SeqCst), 3);
    Ok(())
}

fn assert_seed_requests(server: &Server, uploads: &[&str], polls: usize) {
    let build_path = seed_build_path();
    let mut expected = vec![
        (Method::PUT, "/configuration".to_owned()),
        (Method::PUT, format!("/source/{SEED_PROJECT}/_meta")),
        (Method::PUT, format!("/source/{SEED_PROJECT}/_config")),
    ];
    expected.extend(
        uploads
            .iter()
            .map(|file| (Method::PUT, format!("{build_path}/{file}"))),
    );
    expected.extend((0..polls).map(|_| (Method::GET, build_path.clone())));
    assert_eq!(
        *server.seed_requests.lock().expect("seed request log"),
        expected,
        "seed-base must configure the project before uploading and waiting for readiness"
    );
}

#[tokio::test]
async fn seed_base_uploads_archive_and_waits_for_all_locked_rpms() -> Result<()> {
    let server = server(Mode::SeedArchive).await?;
    let fixture = Fixture::new()?;
    let archive = fixture.seed_archive()?;
    assert_exit(&fixture.seed(&server, &archive).await?, 0);
    assert_seed_requests(&server, &["base.cpio"], 2);
    Ok(())
}

#[tokio::test]
async fn seed_base_falls_back_to_uploading_individual_rpms() -> Result<()> {
    let server = server(Mode::SeedFallback).await?;
    let fixture = Fixture::new()?;
    let archive = fixture.seed_archive()?;
    assert_exit(&fixture.seed(&server, &archive).await?, 0);
    assert_seed_requests(&server, &["base.cpio", RPM, SECOND_RPM], 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn seed_base_refuses_terminal_stdin_before_contacting_api() -> Result<()> {
    use std::io::IsTerminal as _;

    let server = server(Mode::SeedArchive).await?;
    let fixture = Fixture::new()?;
    let archive = fixture.seed_archive()?;
    // The PTY master itself is a terminal, so no terminal emulator is needed.
    let terminal = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")?;
    assert!(terminal.is_terminal(), "expected a terminal on stdin");
    let output = tokio::time::timeout(
        CLI_TIMEOUT,
        fixture.seed_cli(&server, &archive).stdin(terminal).output(),
    )
    .await
    .context("seed-base did not refuse terminal stdin")??;
    assert_exit(&output, 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("refusing to read admin token from a terminal"),
        "unexpected terminal refusal: {stderr}"
    );
    assert!(
        server
            .seed_requests
            .lock()
            .expect("seed request log")
            .is_empty(),
        "seed-base contacted the API before refusing terminal stdin"
    );
    Ok(())
}
