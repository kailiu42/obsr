use std::process::{Output, Stdio};
use std::time::Duration;

use obsr_osc_core::store::Store;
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

#[tokio::test]
async fn meta_flag_xml_round_trips_without_rewriting_unrelated_fields() {
    for (kind, target, path, xml) in [
        (
            "prj",
            "P",
            "/source/P/_meta",
            r#"<?xml version='1.0'?><project name='P' extra='x'><person userid='alice' role='maintainer'/><check><disable arch='A'/><enable/></check><!-- keep --><future /></project>"#,
        ),
        (
            "pkg",
            "P/K",
            "/source/P/K/_meta",
            r#"<package project='P' name='K'><check><enable repository='R'/><disable/></check><group groupid='team' role='maintainer'/><future value='&amp;' /></package>"#,
        ),
    ] {
        let server = ScriptedServer::start([
            get(path, xml),
            ScriptedStep::new("PUT", path, 200, "").with_body(xml, false),
        ])
        .await;
        let (cwd, mut command) = osc(&server.uri());
        let output = command
            .args(["meta", kind, target])
            .output()
            .await
            .expect("read metadata");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, xml.as_bytes());
        std::fs::write(cwd.path().join("metadata.xml"), &output.stdout).expect("save raw metadata");
        let (_cwd, mut command) = osc(&server.uri());
        check(
            command
                .args(["meta", kind, target, "-F"])
                .arg(cwd.path().join("metadata.xml"))
                .output()
                .await
                .expect("upload metadata"),
            0,
            b"Sending meta data...\nDone.\n",
            b"",
        );
        server.verify().expect("raw metadata round trip");
    }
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

#[tokio::test]
async fn signkey_displays_server_inherited_material_without_probing() {
    const PUBLIC_KEY: &str = r#"<pubkey userid="OBS &amp; friends" algo="RSA" keysize="2048" expires="1" fingerprint="AB CD">PUBLIC KEY</pubkey>"#;
    const CERT: &str = r#"<sslcert subject="CN=Project" keyid="10" serial="11" issuer="CN=Issuer" algo="RSA" keysize="4096" begins="0" expires="2" fingerprint="EF 01">CERTIFICATE</sslcert>"#;
    let material = format!(r#"<keyinfo project="Parent">{PUBLIC_KEY}{CERT}</keyinfo>"#);
    let server = ScriptedServer::start([
        get("/source/Parent:Child/_keyinfo", &material),
        get("/source/Parent:Child/_keyinfo", &material),
        get(
            "/source/Parent:Child/_keyinfo",
            format!("<keyinfo>{PUBLIC_KEY}</keyinfo>"),
        ),
    ])
    .await;
    let cases: &[(&[&str], &str)] = &[
        (
            &["signkey", "Parent:Child"],
            concat!(
                "Type        : GPG public key\n",
                "User ID     : OBS & friends\n",
                "Algorithm   : RSA\n",
                "Key size    : 2048\n",
                "Expires     : 1970-01-01 00:00:01\n",
                "Fingerprint : AB CD\n",
                "PUBLIC KEY\n\n",
            ),
        ),
        (
            &["signkey", "--notraverse", "--sslcert", "Parent:Child"],
            concat!(
                "Type        : SSL certificate\n",
                "Subject     : CN=Project\n",
                "Key ID      : 10\n",
                "Serial      : 11\n",
                "Issuer      : CN=Issuer\n",
                "Algorithm   : RSA\n",
                "Key size    : 4096\n",
                "Begins      : 1970-01-01 00:00:00\n",
                "Expires     : 1970-01-01 00:00:02\n",
                "Fingerprint : EF 01\n",
                "CERTIFICATE\n\n",
            ),
        ),
        (&["signkey", "--sslcert", "Parent:Child"], ""),
    ];
    for (args, expected) in cases {
        let (_cwd, mut command) = osc(&server.uri());
        check(
            command
                .args(*args)
                .output()
                .await
                .expect("read signing material"),
            0,
            expected.as_bytes(),
            b"",
        );
    }
    server.verify().expect("one keyinfo request per command");
}

#[tokio::test]
async fn signkey_reports_keyinfo_errors_without_probing() {
    for (status, reason) in [(404, "Not Found"), (403, "Forbidden")] {
        let stderr = format!("Server returned an error: HTTP Error {status}: {reason}\n");
        for options in [&[][..], &["--sslcert"][..], &["--notraverse"][..]] {
            let step = ScriptedStep::new("GET", "/source/P:C/_keyinfo", status, b"");
            let server = ScriptedServer::start([step]).await;
            let (_cwd, mut command) = osc(&server.uri());
            check(
                command
                    .arg("signkey")
                    .args(options)
                    .arg("P:C")
                    .output()
                    .await
                    .expect("read signing material"),
                1,
                b"",
                stderr.as_bytes(),
            );
            server
                .verify()
                .expect("only the requested keyinfo endpoint");
        }
    }
}

#[tokio::test]
async fn signkey_mutations_act_only_on_the_requested_project() {
    const OK: &[u8] = b"<status code=\"ok\"/>\n";
    let server = ScriptedServer::start([
        ScriptedStep::new("POST", "/source/P:C?cmd=createkey", 200, OK),
        ScriptedStep::new("POST", "/source/P:C?cmd=extendkey", 200, OK),
        ScriptedStep::new("DELETE", "/source/P:C/_pubkey", 200, OK),
        ScriptedStep::new("DELETE", "/source/P:C/_pubkey", 404, b""),
    ])
    .await;
    for action in ["--create", "--extend", "--delete"] {
        let (_cwd, mut command) = osc(&server.uri());
        check(
            command
                .args(["signkey", action, "P:C"])
                .output()
                .await
                .expect("change signing key"),
            0,
            OK,
            b"",
        );
    }
    let (_cwd, mut command) = osc(&server.uri());
    check(
        command
            .args(["signkey", "--delete", "P:C"])
            .output()
            .await
            .expect("missing key"),
        1,
        b"",
        b"Server returned an error: HTTP Error 404: Not Found\n",
    );
    server.verify().expect("key mutations never traverse");
}

#[tokio::test]
async fn signkey_uses_the_project_of_a_package_checkout() {
    let server = ScriptedServer::start([get("/source/P:C/_keyinfo", b"<keyinfo/>")]).await;
    let url = server.uri();
    let (cwd, mut command) = osc(&url);
    let metadata = cwd.path().join(".osc");
    std::fs::create_dir(&metadata).expect("create checkout metadata directory");
    for (key, value) in [
        ("_osclib_version", Store::VERSION),
        ("_apiurl", url.as_str()),
        ("_project", "P:C"),
        ("_package", "K"),
    ] {
        std::fs::write(metadata.join(key), value).expect("write checkout metadata");
    }
    check(
        command
            .args(["signkey", "--sslcert"])
            .output()
            .await
            .expect("read checkout project certificate"),
        0,
        b"",
        b"",
    );
    server.verify().expect("default signing key project");
}

async fn delete_with_input(server: &ScriptedServer, args: &[&str], input: &[u8]) -> Output {
    let (_cwd, mut command) = osc(&server.uri());
    let mut child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start deletion command");
    let mut stdin = child.stdin.take().expect("take confirmation input");
    stdin
        .write_all(input)
        .await
        .expect("provide confirmation input");
    drop(stdin);
    tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("deletion process completes")
        .expect("read deletion output")
}

#[tokio::test]
async fn remote_deletion_confirms_targets_and_sends_only_applicable_query_options() {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "DELETE",
            "/source/P/K?force=1&comment=remove+%26+retire",
            200,
            b"",
        ),
        get("/source/Empty", b"<directory count=\"0\"/>"),
        ScriptedStep::new("DELETE", "/source/Empty?comment=unused", 200, b""),
        ScriptedStep::new("DELETE", "/source/Busy?force=1", 200, b""),
    ])
    .await;
    check(
        delete_with_input(
            &server,
            &["rdelete", "-f", "-m", "remove & retire", "P/K"],
            b"yes\n",
        )
        .await,
        0,
        b"",
        b"Delete package 'P/K'? [y/N] \n",
    );
    check(
        delete_with_input(&server, &["deleteprj", "-m", "unused", "Empty"], b"Y\n").await,
        0,
        b"",
        b"Delete project 'Empty'? [y/N] \n",
    );
    check(
        delete_with_input(&server, &["rdelete", "-r", "-f", "Busy"], b"y\n").await,
        0,
        b"",
        b"Delete project 'Busy'? [y/N] \n",
    );
    server
        .verify()
        .expect("confirmed targets and query options");
}

#[tokio::test]
async fn remote_deletion_never_writes_on_cancel_or_eof() {
    let server = ScriptedServer::start([]).await;
    for input in [b"no\n".as_slice(), b"", b"yes"] {
        check(
            delete_with_input(&server, &["rdelete", "-f", "P", "K"], input).await,
            1,
            b"",
            b"Delete package 'P/K'? [y/N] \nDeletion cancelled.\n",
        );
    }
    check(
        delete_with_input(&server, &["deleteprj", "P"], b"\n").await,
        1,
        b"",
        b"Delete project 'P'? [y/N] \nDeletion cancelled.\n",
    );
    server
        .verify()
        .expect("no requests for cancelled deletions");
}

#[tokio::test]
async fn remote_deletion_rejects_ambiguous_targets_and_does_not_treat_force_as_recursive() {
    let server = ScriptedServer::start([get(
        "/source/Busy",
        b"<directory><entry name=\"K\"/></directory>",
    )])
    .await;
    for args in [
        &["rdelete", "-r", ""][..],
        &["rdelete", "-r", "P/"],
        &["rdelete", "-r", "P", "."],
        &["deleteprj", "-r", "P/K"],
        &["deleteprj", "-r", "P", "K"],
    ] {
        let (_cwd, mut command) = osc(&server.uri());
        let output = command
            .args(args)
            .output()
            .await
            .expect("invalid deletion target");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    check(
        delete_with_input(&server, &["deleteprj", "-f", "Busy"], b"yes\n").await,
        1,
        b"",
        b"Delete project 'Busy'? [y/N] \nProject 'Busy' contains packages. Use --recursive to delete it and its packages.\n",
    );
    server
        .verify()
        .expect("unsafe deletions never reach DELETE");
}

#[tokio::test]
async fn remote_deletion_reports_server_refusal_after_confirmation() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "DELETE",
        "/source/P/K",
        403,
        b"<status code=\"delete_package_no_permission\"><summary>Not your package</summary></status>",
    )])
    .await;
    check(
        delete_with_input(&server, &["rdelete", "P", "K"], b"yes\n").await,
        1,
        b"",
        b"Delete package 'P/K'? [y/N] \nServer returned an error: HTTP Error 403: Forbidden\nNot your package\n",
    );
    server.verify().expect("one denied DELETE with no retries");
}
