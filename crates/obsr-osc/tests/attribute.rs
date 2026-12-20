use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

const PROJECT: &str = "/source/P/_attribute";
const PACKAGE: &str = "/source/P/pkg/_attribute";
const BINARY: &str = "/source/P/pkg/bin/_attribute";
const OK: &str = "<status code=\"ok\"/>\n";

fn sandbox(server: &ScriptedServer) -> TempDir {
    let dir = tempfile::tempdir().expect("temporary working directory");
    let url = server.uri();
    fs::write(
        dir.path().join("oscrc"),
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write oscrc");
    dir
}

async fn invoke(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(["meta", "attribute"])
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("run meta attribute")
}

fn post(path: &str, body: &str) -> ScriptedStep {
    ScriptedStep::new("POST", path, 200, OK).with_body(body, true)
}

fn assert_stdout(output: Output, expected: &str) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, expected.as_bytes());
}

#[tokio::test]
async fn shows_raw_attributes_in_all_three_scopes_and_sends_only_selected_flags() {
    const PROJECT_XML: &str =
        "<attributes>\n <attribute namespace='NS' name='Name'/>\n</attributes>";
    const PACKAGE_XML: &str = "<attributes>\r\n</attributes>\r\n";
    const BINARY_XML: &str = "<attributes />";
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", PROJECT, 200, PROJECT_XML),
        ScriptedStep::new(
            "GET",
            "/source/P/pkg/_attribute/NS:Name?with_default=1&with_project=1",
            200,
            PACKAGE_XML,
        ),
        ScriptedStep::new(
            "GET",
            "/source/P/pkg/bin/_attribute/NS:Name?with_default=1",
            200,
            BINARY_XML,
        ),
    ])
    .await;
    let dir = sandbox(&server);

    assert_stdout(invoke(&dir, &["P"]).await, PROJECT_XML);
    assert_stdout(
        invoke(
            &dir,
            &[
                "--attribute-project",
                "P",
                "pkg",
                "-a",
                "NS:Name",
                "--attribute-defaults",
            ],
        )
        .await,
        PACKAGE_XML,
    );
    assert_stdout(
        invoke(
            &dir,
            &[
                "P/pkg/bin",
                "--attribute",
                "NS:Name",
                "--attribute-defaults",
            ],
        )
        .await,
        BINARY_XML,
    );
    server.verify().expect("expected scope, flags and methods");
}

#[tokio::test]
async fn creates_empty_or_sets_ordered_csv_values_with_xml_escaping() {
    let server = ScriptedServer::start([
        post(
            PROJECT,
            r#"<attributes><attribute namespace="NS" name="Empty"/></attributes>"#,
        ),
        post(
            BINARY,
            concat!(
                r#"<attributes><attribute namespace="N&amp;" name="T&quot;&apos;">"#,
                "<value>a&lt;&amp;&quot;&apos;&gt;</value><value/>",
                "<value>a&lt;&amp;&quot;&apos;&gt;</value><value> last </value>",
                "</attribute></attributes>",
            ),
        ),
    ])
    .await;
    let dir = sandbox(&server);

    assert_stdout(invoke(&dir, &["P", "-a", "NS:Empty", "-c"]).await, OK);
    assert_stdout(
        invoke(
            &dir,
            &[
                "P/pkg/bin",
                "-a",
                "N&:T\"'",
                "--create",
                "-s",
                "a<&\"'>,,a<&\"'>, last ",
            ],
        )
        .await,
        OK,
    );
    server.verify().expect("expected XML replacements");
}

#[tokio::test]
async fn adds_only_to_the_selected_package_attribute_and_keeps_duplicate_existing_values() {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            PACKAGE,
            200,
            concat!(
                "<attributes>",
                "<attribute namespace='NS' name='Name' binary='bin'><value>incoming</value></attribute>",
                "<attribute namespace='other' name='Name'><value>other</value></attribute>",
                "<attribute namespace='NS' name='Other'><value>other</value></attribute>",
                "<attribute namespace='NS' name='Name'>",
                "<issue name='42' tracker='tracker'/><value>a&amp;b</value><value/><value>a&amp;b</value>",
                "</attribute></attributes>",
            ),
        ),
        post(
            PACKAGE,
            concat!(
                "<attributes><attribute namespace='NS' name='Name'>",
                "<value>a&amp;b</value><value/><value>a&amp;b</value>",
                "<value>incoming</value><value>&lt;new&gt;</value><value>other</value>",
                "<issue name='42' tracker='tracker'/></attribute></attributes>",
            ),
        ),
    ])
    .await;
    let dir = sandbox(&server);
    assert_stdout(
        invoke(
            &dir,
            &[
                "P",
                "pkg",
                "-a",
                "NS:Name",
                "--attribute-defaults",
                "--attribute-project",
                "--add",
                "incoming,<new>,a&b,incoming,other,<new>,",
            ],
        )
        .await,
        OK,
    );
    server
        .verify()
        .expect("only the package layer is read and replaced");
}

#[tokio::test]
async fn adds_to_the_binary_layer_and_creates_missing_attributes() {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            BINARY,
            200,
            "<attributes><attribute namespace='NS' name='Name' binary='bin'><value>old</value></attribute></attributes>",
        ),
        post(
            BINARY,
            "<attributes><attribute namespace='NS' name='Name'><value>old</value><value>new</value></attribute></attributes>",
        ),
        ScriptedStep::new("GET", PROJECT, 200, "<attributes/>"),
        post(
            PROJECT,
            "<attributes><attribute namespace='NS' name='Name'><value>new</value></attribute></attributes>",
        ),
    ])
    .await;
    let dir = sandbox(&server);

    assert_stdout(
        invoke(
            &dir,
            &["P", "pkg", "bin", "-a", "NS:Name", "--add", "old,new"],
        )
        .await,
        OK,
    );
    assert_stdout(
        invoke(&dir, &["P", "--attribute", "NS:Name", "--add", "new,new"]).await,
        OK,
    );
    server
        .verify()
        .expect("expected scoped reads and replacements");
}

#[tokio::test]
async fn deletes_only_named_attributes() {
    let server = ScriptedServer::start([
        ScriptedStep::new("DELETE", "/source/P/_attribute/NS:Name", 200, OK),
        ScriptedStep::new("DELETE", "/source/P/pkg/_attribute/NS:Name", 200, OK),
        ScriptedStep::new("DELETE", "/source/P/pkg/bin/_attribute/NS:Name", 200, OK),
    ])
    .await;
    let dir = sandbox(&server);
    for scope in ["P", "P/pkg", "P/pkg/bin"] {
        assert_stdout(
            invoke(&dir, &[scope, "--delete", "--attribute", "NS:Name"]).await,
            OK,
        );
    }
    server.verify().expect("only named resources were deleted");
}

#[tokio::test]
async fn adds_nothing_after_http_or_xml_read_failure() {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", PACKAGE, 404, "<status code='unknown_package'/>"),
        ScriptedStep::new("GET", PACKAGE, 200, "<status code='ok'/>"),
        ScriptedStep::new("GET", PACKAGE, 200, "<attributes><attribute"),
    ])
    .await;
    let dir = sandbox(&server);
    for error in [
        "HTTP Error 404",
        "could not decode OBS XML",
        "could not decode OBS XML",
    ] {
        let output = invoke(&dir, &["P/pkg", "-a", "NS:Name", "--add", "new"]).await;
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(error),
            "{output:?}"
        );
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    server.verify().expect("failed reads never send a POST");
}

#[tokio::test]
async fn rejects_missing_or_malformed_names_and_incompatible_flags_without_requests() {
    let server = ScriptedServer::start([]).await;
    let dir = sandbox(&server);
    for args in [
        &["P", "--delete"][..],
        &["P", "--create"],
        &["P", "--attribute", "NS:two:names", "--set", "x"],
        &["P", "--attribute", "NS:", "--add", "x"],
        &["P", "--attribute", "NS/other:Name", "--delete"],
        &["P", "--attribute-project"],
        &["P", "-a", "NS:Name", "--add", "x", "--set", "y"],
        &["P", "-a", "NS:Name", "--delete", "--create"],
    ] {
        let output = invoke(&dir, args).await;
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }
    server
        .verify()
        .expect("invalid commands never send requests");
}
