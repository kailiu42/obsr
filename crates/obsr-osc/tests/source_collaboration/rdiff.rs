use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};

use super::osc;

async fn rdiff(server: &ScriptedServer, options: &[&str]) -> Output {
    let (_cwd, mut command) = osc(&server.uri());
    command
        .args(["--no-pager", "rdiff"])
        .args(options)
        .output()
        .await
        .expect("run remote diff")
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

#[tokio::test]
async fn posts_to_the_new_side_and_selects_both_revision_directions() {
    const DIFF: &[u8] = b"--- note (revision 1)\n+++ note (revision 2)\n@@ -1 +1 @@\n-a\n+b\n";
    let cases: &[(&[&str], &str)] = &[
        (&["Old/pkg"], "/source/Old/pkg?cmd=diff&expand=1&unified=1"),
        (
            &["Old", "pkg", "New"],
            "/source/New/pkg?cmd=diff&expand=1&oproject=Old&opackage=pkg&unified=1",
        ),
        (
            &["-r", "0:8", "Old/pkg:debug", "New/other:"],
            "/source/New/other?cmd=diff&expand=1&oproject=Old&opackage=pkg&orev=0&rev=8&unified=1",
        ),
        (
            &["-r", ":17", "Old", "pkg"],
            "/source/Old/pkg?cmd=diff&expand=1&rev=17&unified=1",
        ),
        (
            &["-r", "3:latest", "Old/pkg"],
            "/source/Old/pkg?cmd=diff&expand=1&orev=3&rev=latest&unified=1",
        ),
        (
            &["-c", "1", "Old/pkg"],
            "/source/Old/pkg?cmd=diff&expand=1&orev=0&rev=1&unified=1",
        ),
        (
            &["--change", "-1", "Old/pkg"],
            "/source/Old/pkg?cmd=diff&expand=1&orev=1&rev=0&unified=1",
        ),
    ];
    let server = ScriptedServer::start(
        cases
            .iter()
            .map(|(_, target)| ScriptedStep::new("POST", target, 200, DIFF)),
    )
    .await;
    for (options, _) in cases {
        check(rdiff(&server, options).await, 0, DIFF, b"");
    }
    server.verify().expect("remote diff selection requests");
}

#[tokio::test]
async fn archive_filters_keep_order_and_project_metadata_returns_raw_xml() {
    const PLAIN: &[u8] = b"archive.tar/payload.txt\n1c1\n< alpha\n---\n> beta";
    const XML: &[u8] = b"<sourcediff>\n  <old rev='1'/><new rev='2'/>\n  <files/>\n</sourcediff>\n";
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "POST",
            "/source/Old/pkg?cmd=diff&filelimit=0&tarlimit=15&file%5B%5D=archive.tar%2Fpayload.txt&file%5B%5D=note&file%5B%5D=archive.tar%2Fpayload.txt",
            200,
            PLAIN,
        ),
        ScriptedStep::new(
            "POST",
            "/source/Old/_project?cmd=diff&meta=1&view=xml",
            200,
            XML,
        ),
    ])
    .await;
    check(
        rdiff(
            &server,
            &[
                "-pu",
                "--filelimit=0",
                "--tarlimit=15",
                "--file",
                "archive.tar/payload.txt",
                "--file",
                "note",
                "--file",
                "archive.tar/payload.txt",
                "Old/pkg",
            ],
        )
        .await,
        0,
        PLAIN,
        b"",
    );
    check(
        rdiff(&server, &["Old", "--meta", "--xml"]).await,
        0,
        XML,
        b"",
    );
    server.verify().expect("archive and metadata diff requests");
}

#[tokio::test]
async fn groups_issue_labels_but_does_not_rebuild_xml() {
    const TARGET: &str = "/source/Old/pkg?cmd=diff&expand=1&onlyissues=1&view=xml&unified=0";
    const XML: &str = concat!(
        "<sourcediff><files/><issues>\n",
        "<issue state='deleted' label='bsc#103'/>\n",
        "<issue state='added' label='security &amp; safety'/>\n",
        "<issue state='changed' label='bsc#101'/>\n",
        "<issue state='added' label='bsc#102'/>\n",
        "</issues></sourcediff>\n",
    );
    let server = ScriptedServer::start([
        ScriptedStep::new("POST", TARGET, 200, XML),
        ScriptedStep::new("POST", TARGET, 200, XML),
        ScriptedStep::new("POST", TARGET, 200, "<sourcediff><files/></sourcediff>"),
    ])
    .await;
    check(
        rdiff(&server, &["--issues-only", "Old/pkg"]).await,
        0,
        b"added:\n----------\nsecurity & safety\nbsc#102\n\nchanged:\n----------\nbsc#101\n\ndeleted:\n----------\nbsc#103\n",
        b"",
    );
    check(
        rdiff(&server, &["--issues-only", "--xml", "Old/pkg"]).await,
        0,
        XML.as_bytes(),
        b"",
    );
    check(
        rdiff(&server, &["--issues-only", "Old/pkg"]).await,
        0,
        b"added:\n----------\n\n\nchanged:\n----------\n\n\ndeleted:\n----------\n\n",
        b"",
    );
    server.verify().expect("issue diff requests");
}

#[tokio::test]
async fn reports_http_errors_unless_missing_ok_is_requested() {
    const ERROR: &str =
        "<status code='unknown_package'><summary>Package is missing</summary></status>";
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "POST",
            "/source/Old/pkg?cmd=diff&expand=1&unified=1",
            404,
            ERROR,
        ),
        ScriptedStep::new(
            "POST",
            "/source/Old/pkg?cmd=diff&expand=1&missingok=1&onlyissues=1&view=xml&unified=0",
            404,
            ERROR,
        ),
    ])
    .await;
    check(
        rdiff(&server, &["Old/pkg"]).await,
        1,
        b"",
        b"Server returned an error: HTTP Error 404: Not Found\nPackage is missing\n",
    );
    check(
        rdiff(&server, &["--missingok", "--issues-only", "Old/pkg"]).await,
        0,
        format!("# diff failed: {ERROR}\n").as_bytes(),
        b"",
    );
    server.verify().expect("missing package diff requests");
}
