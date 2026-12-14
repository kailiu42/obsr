use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

const PKG_PATH: &str = "/source/P/pkg/_meta";
const PROJECT_PATH: &str = "/source/P/_meta";
const PKG: &str = r#"<package name="pkg" project="P"><title/><description/></package>"#;
const PKG_WITH_ALICE: &str = concat!(
    r#"<package name="pkg" project="P"><title/><description/>"#,
    r#"<person userid="alice" role="maintainer"/></package>"#,
);
const OK: &str = r#"<status code="ok"/>"#;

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

fn package_checkout(dir: &TempDir, server: &ScriptedServer) {
    let store = dir.path().join(".osc");
    fs::create_dir_all(store.join("sources")).expect("create package store");
    for (name, value) in [
        ("_project", "P:outer:inner\n".to_owned()),
        ("_package", "pkg\n".to_owned()),
        ("_apiurl", format!("{}\n", server.uri())),
        ("_osclib_version", "2.0\n".to_owned()),
    ] {
        fs::write(store.join(name), value).expect("write working copy metadata");
    }
}

async fn invoke(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .arg("maintainer")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("run maintainer")
}

fn get(path: &str, data: &str) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, data)
}

fn put(path: &str, status: u16, result: &str, body: &str) -> ScriptedStep {
    ScriptedStep::new("PUT", path, status, result).with_body(body, false)
}

fn assert_status(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn unresolved_package_placeholder_never_targets_the_project() {
    let server = ScriptedServer::start([]).await;
    let dir = sandbox(&server);
    for target in [&["P", "."][..], &["P/."]] {
        let output = invoke(&dir, &[&["--add", "alice"][..], target].concat()).await;
        assert!(!output.status.success());
    }
    server.verify().expect("no project requests");
}

#[tokio::test]
async fn lists_local_and_inherited_people_and_groups_from_the_working_copy() {
    let server = ScriptedServer::start([
        get(
            "/source/P:outer:inner/pkg/_meta",
            r#"<package name="pkg" project="P:outer:inner"><person userid="alice" role="maintainer"/><group groupid="bugs" role="bugowner"/></package>"#,
        ),
        get(
            "/source/P:outer:inner/_meta",
            r#"<project name="P:outer:inner"><group groupid="packagers" role="maintainer"/><person userid="ignored" role="reviewer"/></project>"#,
        ),
        ScriptedStep::new("GET", "/source/P:outer/_meta", 404, ""),
        get(
            PROJECT_PATH,
            r#"<project name="P"><person userid="parent" role="bugowner"/></project>"#,
        ),
    ])
    .await;
    let dir = sandbox(&server);
    package_checkout(&dir, &server);
    let output = invoke(&dir, &[]).await;
    assert_status(&output, 0);
    assert_eq!(
        output.stdout,
        b"bugowner of P:outer:inner/pkg : \n group:bugs, parent (inherited from P)\n\n\
          maintainer of P:outer:inner/pkg : \n alice, group:packagers (inherited from P:outer:inner)\n\n"
    );
    assert!(output.stderr.is_empty());
    server.verify().expect("ordered package and project reads");
}

#[tokio::test]
async fn bugowner_fallback_uses_maintainers_only_when_no_bugowner_is_defined() {
    let server = ScriptedServer::start([
        get(PKG_PATH, PKG_WITH_ALICE),
        get(PROJECT_PATH, r#"<project name="P"/>"#),
        get(PKG_PATH, PKG_WITH_ALICE),
        get(
            PROJECT_PATH,
            r#"<project name="P"><group groupid="bugs" role="bugowner"/></project>"#,
        ),
    ])
    .await;
    let dir = sandbox(&server);
    for expected in [
        &b"maintainer of P/pkg : \n alice\n\n"[..],
        b"bugowner of P/pkg : \n group:bugs (inherited from P)\n\n",
    ] {
        let output = invoke(&dir, &["-B", "P/pkg"]).await;
        assert_status(&output, 0);
        assert_eq!(output.stdout, expected);
        assert!(output.stderr.is_empty());
    }
    server
        .verify()
        .expect("fall back only after inspecting inherited roles");
}

#[tokio::test]
async fn adds_a_group_with_one_verified_write_and_preserves_unrelated_xml_bytes() {
    const OLD: &str = concat!(
        "<?xml version='1.0'?>\n",
        "<project name='P'><title/><description/><person userid='alice' role='maintainer'/>",
        "<future attr='&amp;'><!-- retained --><nested/></future></project>\n"
    );
    const EDITED: &str = concat!(
        "<?xml version='1.0'?>\n",
        "<project name='P'><title/><description/><person userid='alice' role='maintainer'/>",
        "<future attr='&amp;'><!-- retained --><nested/></future>",
        "<group groupid=\"bugs\" role=\"bugowner\"/><group groupid=\"bugs\" role=\"maintainer\"/>",
        "</project>\n",
    );
    // An origin can reformat the document while preserving the written assignments.
    const WRITTEN: &str = concat!(
        "<project name=\"P\">\n",
        "<title/><description/><person userid=\"alice\" role=\"maintainer\"/>\n",
        "<future attr=\"&amp;\"><!-- retained --><nested /></future>\n",
        "<group role=\"bugowner\" groupid=\"bugs\" />",
        "<group role=\"maintainer\" groupid=\"bugs\" />\n",
        "</project>\n",
    );
    let server = ScriptedServer::start([
        get(PROJECT_PATH, OLD),
        get(PROJECT_PATH, OLD),
        put(PROJECT_PATH, 200, OK, EDITED),
        get(PROJECT_PATH, WRITTEN),
    ])
    .await;
    let output = invoke(
        &sandbox(&server),
        &[
            "-q",
            "P",
            "--add",
            "group:bugs",
            "-r",
            "bugowner",
            "-r",
            "maintainer",
        ],
    )
    .await;
    assert_status(&output, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    server.verify().expect("exact read, write and verification");
}

#[tokio::test]
async fn deletes_the_local_role_without_touching_the_same_group_or_other_roles() {
    const OLD: &str = concat!(
        "<package name='pkg' project='P'><person userid='alice' role='maintainer'/>",
        "<person userid='alice' role='bugowner'/><group groupid='alice' role='maintainer'/>",
        "</package>",
    );
    const EDITED: &str = concat!(
        "<package name='pkg' project='P'>",
        "<person userid='alice' role='bugowner'/><group groupid='alice' role='maintainer'/>",
        "</package>",
    );
    let server = ScriptedServer::start([
        get(PKG_PATH, OLD),
        get(PKG_PATH, OLD),
        put(PKG_PATH, 200, OK, EDITED),
        get(PKG_PATH, EDITED),
    ])
    .await;
    let output = invoke(&sandbox(&server), &["--delete", "alice", "P/pkg"]).await;
    assert_status(&output, 0);
    assert_eq!(output.stdout, b"Updated local roles for alice in P/pkg.\n");
    assert!(output.stderr.is_empty());
    server
        .verify()
        .expect("only the direct default role was deleted");
}

#[tokio::test]
async fn idempotent_changes_neither_write_nor_edit_an_ancestor() {
    let server = ScriptedServer::start([get(PKG_PATH, PKG_WITH_ALICE), get(PKG_PATH, PKG)]).await;
    let dir = sandbox(&server);
    for operation in ["--add", "--delete"] {
        let output = invoke(&dir, &[operation, "alice", "P", "pkg"]).await;
        assert_status(&output, 0);
        assert_eq!(output.stdout, b"No local role changes needed in P/pkg.\n");
        assert!(output.stderr.is_empty());
    }
    server.verify().expect("two initial reads only");
}

#[tokio::test]
async fn aborts_before_put_if_unrelated_metadata_changed_since_reading() {
    const CHANGED: &str = r#"<package name="pkg" project="P"><title>someone else's edit</title><description/></package>"#;
    let server = ScriptedServer::start([get(PKG_PATH, PKG), get(PKG_PATH, CHANGED)]).await;
    let output = invoke(&sandbox(&server), &["--add", "alice", "P/pkg"]).await;
    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Metadata for P/pkg changed before the update; no roles were written.\n"
    );
    server
        .verify()
        .expect("conflicting metadata was not overwritten");
}

#[tokio::test]
async fn a_failed_or_conflicting_put_is_not_retried() {
    for (status, reason) in [(403, "Forbidden"), (409, "Conflict")] {
        let server = ScriptedServer::start([
            get(PKG_PATH, PKG),
            get(PKG_PATH, PKG),
            put(PKG_PATH, status, "<status/>", PKG_WITH_ALICE),
        ])
        .await;
        let output = invoke(&sandbox(&server), &["-a", "alice", "P/pkg"]).await;
        assert_status(&output, 1);
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("HTTP Error {status}: {reason}"))
        );
        server.verify().expect("the refused write was not retried");
    }
}

#[tokio::test]
async fn a_success_response_without_the_requested_role_change_fails_verification() {
    let server = ScriptedServer::start([
        get(PKG_PATH, PKG),
        get(PKG_PATH, PKG),
        put(PKG_PATH, 200, OK, PKG_WITH_ALICE),
        get(PKG_PATH, PKG),
    ])
    .await;
    let output = invoke(&sandbox(&server), &["-a", "alice", "P/pkg"]).await;
    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Could not verify the role update in P/pkg after writing; no retry was attempted.\n"
    );
    server.verify().expect("unverified write was not retried");
}

#[tokio::test]
async fn refuses_to_edit_metadata_supplied_by_a_linked_project() {
    let server = ScriptedServer::start([get(
        PKG_PATH,
        r#"<package name="pkg" project="Other"><title/><description/></package>"#,
    )])
    .await;
    let output = invoke(&sandbox(&server), &["-a", "alice", "P/pkg"]).await;
    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Cannot edit roles in P/pkg: metadata is inherited from Other/pkg.\n"
    );
    server
        .verify()
        .expect("linked package metadata was not written");
}

#[tokio::test]
async fn rejects_an_empty_group_and_conflicting_edits_without_requests() {
    let server = ScriptedServer::start([]).await;
    let dir = sandbox(&server);
    for args in [
        &["--add", "group:", "P/pkg"][..],
        &["--add", "alice", "--delete", "alice", "P/pkg"],
        &["--add", "alice", "P/"],
    ] {
        let output = invoke(&dir, args).await;
        assert_status(&output, 2);
        assert!(output.stdout.is_empty());
    }
    server.verify().expect("invalid inputs made no requests");
}
