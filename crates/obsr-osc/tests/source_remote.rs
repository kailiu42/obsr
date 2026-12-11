use std::process::Output;
use std::time::Duration;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

fn osc(url: &str) -> (TempDir, Command) {
    let cwd = tempfile::tempdir().expect("temporary working directory");
    let config = cwd.path().join("oscrc");
    std::fs::write(
        &config,
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write oscrc");
    let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
    command
        .current_dir(cwd.path())
        .env_clear()
        .env("HOME", cwd.path())
        .env("XDG_STATE_HOME", cwd.path().join("state"))
        .env("OSC_CONFIG", config)
        .kill_on_drop(true);
    (cwd, command)
}

fn check(output: Output, code: i32, stdout: &[u8], stderr: &[u8]) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, stdout, "stdout");
    assert_eq!(output.stderr, stderr, "stderr");
}

fn get(target: &str, data: impl AsRef<[u8]>) -> ScriptedStep {
    ScriptedStep::new("GET", target, 200, data)
}

// Requests and output captured with osc 5471c710 against a local HTTP server.
#[tokio::test]
async fn long_list_aliases_select_the_same_expansion_as_python_osc() {
    const LIST: &[u8] = br#"<directory name="K" rev="7"><entry name="file" md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" size="5" mtime="946684800"/></directory>"#;
    const LONG: &[u8] = b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb       7         5 Jan 01  2000 file\n";
    let server = ScriptedServer::start([
        get("/source/P/K?rev=latest", LIST),
        get("/source/P/K?expand=1&rev=latest", LIST),
        get("/source/P/K?expand=1&rev=latest", LIST),
        get("/source/P/K?rev=latest", LIST),
    ])
    .await;
    let cases: &[(&[&str], i32, &[u8])] = &[
        (&["ll", "P/K"], 0, LONG),
        (&["lL", "P/K"], 0, LONG),
        (&["LL", "-u", "P/K"], 0, LONG),
        (
            &["ls", "P/K/not-there"],
            1,
            b"file 'not-there' does not exist\n",
        ),
    ];
    for (args, code, expected) in cases {
        let (_cwd, mut command) = osc(&server.uri());
        check(
            command.args(*args).output().await.expect("list"),
            *code,
            expected,
            b"",
        );
    }
    server.verify().expect("list requests");
}

#[tokio::test]
async fn binary_list_preserves_repository_order_and_prints_missing_file_metadata() {
    let server = ScriptedServer::start([
        get("/source/P/_meta", br#"<project name="P"><title/><description/><repository name="repo"><arch>x86_64</arch><arch>aarch64</arch></repository></project>"#),
        get("/build/P/repo/x86_64/_repository", br#"<binarylist><binary filename="a.rpm" size="" mtime="946684800"/></binarylist>"#),
        get("/build/P/repo/aarch64/_repository", br#"<binarylist><binary filename="b.rpm" size="4"/></binarylist>"#),
    ])
    .await;
    let (_cwd, mut command) = osc(&server.uri());
    check(
        command.args(["ls", "-bl", "-r", "repo", "P"]).output().await.expect("repo listing"),
        0,
        b"repo/x86_64\n  unknown Jan 01  2000 a.rpm                                   \nrepo/aarch64\n        4      unknown b.rpm                                   \n",
        b"",
    );
    server.verify().expect("binary requests");
}

#[tokio::test]
async fn meta_refuses_to_edit_inherited_package_metadata() {
    let server = ScriptedServer::start([get(
        "/source/P/K/_meta",
        br#"<package name="K" project="Other"/>"#,
    )])
    .await;
    let (_cwd, mut command) = osc(&server.uri());
    check(
        command.args(["meta", "pkg", "-e", "P/K"]).output().await.expect("inherited metadata"),
        0,
        b"The package is linked from a different project.\nIf you want to edit the meta of the package create first a branch.\n  osc branch Other K P\n  osc meta pkg P K -e\n",
        b"",
    );
    server.verify().expect("no metadata update");
}

#[tokio::test]
async fn cat_preserves_binary_content_and_less_sanitizes_without_a_terminal() {
    let unsafe_text = b"hello\x00\n";
    let server = ScriptedServer::start([
        get("/source/P/K/file?rev=7", unsafe_text),
        get("/source/P/K/file?rev=7", unsafe_text),
    ])
    .await;
    for (cmd, expected) in [("cat", unsafe_text.as_slice()), ("less", b"hello\n")] {
        let (_cwd, mut command) = osc(&server.uri());
        check(
            command
                .args([cmd, "-u", "-r", "7", "P/K/file"])
                .output()
                .await
                .expect("read source"),
            0,
            expected,
            b"",
        );
    }
    server.verify().expect("file requests");
}

#[tokio::test]
async fn cat_rejects_a_truncated_file_with_the_declared_and_actual_sizes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listen");
    let base = format!("http://{}", listener.local_addr().expect("server address"));
    let (_cwd, mut command) = osc(&base);
    let serve = async {
        let (stream, _) = listener.accept().await.expect("accept source download");
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.expect("read request");
        assert_eq!(line, "GET /source/P/K/file HTTP/1.1\r\n");
        loop {
            line.clear();
            let count = stream.read_line(&mut line).await.expect("read header");
            assert_ne!(count, 0, "request unexpectedly ended before the headers");
            if line == "\r\n" {
                break;
            }
        }
        let mut stream = stream.into_inner();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhello")
            .await
            .expect("write truncated response");
        stream.shutdown().await.expect("close truncated response");
    };
    let (output, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(command.args(["cat", "-u", "P/K/file"]).output(), serve)
    })
    .await
    .expect("finish truncated download");
    check(
        output.expect("run cat"),
        1,
        b"hello",
        format!("Content-Length is not matching file size for {base}/source/P/K/file: 8 vs 5 file size\n")
            .as_bytes(),
    );
}

#[tokio::test]
async fn whois_deduplicates_logins_and_reports_missing_optional_profile_fields() {
    let server = ScriptedServer::start([
        get("/person/alice", b"<person><login>alice</login><realname>Alice</realname><email>alice@example.test</email></person>"),
        ScriptedStep::new("GET", "/person/missing", 404, b""),
        get("/person/bob", b"<person><login>bob</login><email/></person>"),
    ])
    .await;
    let (_cwd, mut command) = osc(&server.uri());
    check(
        command
            .args(["who", "alice", "missing", "alice", "bob"])
            .output()
            .await
            .expect("whois"),
        0,
        b"alice: \"Alice\" <alice@example.test>\nbob: \"None\" <None>\n",
        b"WARNING: User 'missing' does not exist\n",
    );
    server.verify().expect("profile requests");
}
