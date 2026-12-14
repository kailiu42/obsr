use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

// Used with the corresponding cases from osc/tests/test_results.py at osc@5471c710.
const CLEAN: &[u8] =
    include_bytes!("../../obsr-osc-core/tests/data/upstream-wc/results_fixtures/result.xml");
const DIRTY: &[u8] =
    include_bytes!("../../obsr-osc-core/tests/data/upstream-wc/results_fixtures/result-dirty.xml");
const STATE: &str = "c57e2ee592dbbf26ebf19cc4f1bc1e83";

fn get(path: &str, response: impl AsRef<[u8]>) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, response)
}

fn setup(server: &ScriptedServer, general: &str) -> TempDir {
    let dir = tempfile::tempdir().expect("create test directory");
    let root = server.uri();
    fs::write(
        dir.path().join("oscrc"),
        format!(
            "[general]\napiurl={root}\n{general}\n[{root}]\nallow_http=1\noidc_token_store=file\n"
        ),
    )
    .expect("write test oscrc");
    dir
}

fn package_checkout(dir: &TempDir, server: &ScriptedServer) {
    let store = dir.path().join(".osc");
    fs::create_dir_all(store.join("sources")).expect("create package store");
    for (name, value) in [
        ("_project", "P\n".to_owned()),
        ("_package", "pkg\n".to_owned()),
        ("_apiurl", format!("{}\n", server.uri())),
        ("_osclib_version", "2.0\n".to_owned()),
    ] {
        fs::write(store.join(name), value).expect("write package marker");
    }
}

async fn invoke(server: &ScriptedServer, dir: &TempDir, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("run osc");
    server.verify().expect("exact API request sequence");
    output
}

fn assert_output(output: &Output, code: i32, stdout: &[u8], stderr: &[u8]) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout,
        stdout,
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(output.stderr, stderr, "stderr");
}

#[tokio::test]
async fn upstream_prjresults() {
    let server = ScriptedServer::start([get("/build/testproject/_result", CLEAN)]).await;
    let dir = setup(&server, "");
    let output = invoke(&server, &dir, &["prjresults", "--xml", "testproject"]).await;
    assert_output(&output, 0, &[CLEAN, b"\n"].concat(), b"");
}

#[tokio::test]
async fn upstream_prjresults_watch() {
    let server = ScriptedServer::start([
        get("/build/testproject/_result", DIRTY),
        get(
            &format!("/build/testproject/_result?oldstate={STATE}"),
            CLEAN,
        ),
    ])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &["prjresults", "--watch", "--xml", "testproject"],
    )
    .await;
    assert_output(&output, 0, &[DIRTY, b"\n", CLEAN, b"\n"].concat(), b"");
}

#[tokio::test]
async fn upstream_results() {
    let server = ScriptedServer::start([get(
        "/build/testproject/_result?package=python-MarkupSafe&multibuild=1&locallink=1",
        CLEAN,
    )])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &["results", "--xml", "testproject", "python-MarkupSafe"],
    )
    .await;
    assert_output(&output, 0, CLEAN, b"");
}

#[tokio::test]
async fn upstream_results_watch() {
    let server = ScriptedServer::start([
        get(
            "/build/testproject/_result?package=python-MarkupSafe&multibuild=1&locallink=1",
            DIRTY,
        ),
        get(
            &format!("/build/testproject/_result?package=python-MarkupSafe&oldstate={STATE}&multibuild=1&locallink=1"),
            CLEAN,
        ),
    ])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &[
            "results",
            "--watch",
            "--xml",
            "testproject",
            "python-MarkupSafe",
        ],
    )
    .await;
    assert_output(&output, 0, &[DIRTY, CLEAN].concat(), b"");
}

#[tokio::test]
async fn results_report_bad_gateway_without_retries() {
    const PROJECT_RESULT: &str = "/build/testproject/_result";
    const PACKAGE_RESULT: &str =
        "/build/testproject/_result?package=python-MarkupSafe&multibuild=1&locallink=1";
    let cases: &[(&[&str], &str)] = &[
        (&["prjresults", "--xml", "testproject"], PROJECT_RESULT),
        (
            &["prjresults", "--watch", "--xml", "testproject"],
            PROJECT_RESULT,
        ),
        (
            &["results", "--xml", "testproject", "python-MarkupSafe"],
            PACKAGE_RESULT,
        ),
        (
            &[
                "results",
                "--watch",
                "--xml",
                "testproject",
                "python-MarkupSafe",
            ],
            PACKAGE_RESULT,
        ),
    ];
    for &(args, target) in cases {
        let server =
            ScriptedServer::start([ScriptedStep::new("GET", target, 502, b"Bad Gateway")]).await;
        let dir = setup(&server, "http_retries=0");
        let output = invoke(&server, &dir, args).await;
        assert_output(
            &output,
            1,
            b"",
            b"Server returned an error: HTTP Error 502: Bad Gateway\n",
        );
    }
}

#[tokio::test]
async fn results_watch_keeps_multibuild_disabled_after_unsupported_response() {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/build/testproject/_result?package=python-MarkupSafe&multibuild=1&locallink=1&repository=one&repository=two&arch=x86_64",
            400,
            b"<status code=\"bad_request\"><summary>unsupported multibuild parameter</summary></status>",
        ),
        get(
            "/build/testproject/_result?package=python-MarkupSafe&repository=one&repository=two&arch=x86_64",
            DIRTY,
        ),
        get(
            &format!("/build/testproject/_result?package=python-MarkupSafe&oldstate={STATE}&repository=one&repository=two&arch=x86_64"),
            CLEAN,
        ),
    ])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &[
            "r",
            "-w",
            "--xml",
            "-r",
            "one",
            "-r",
            "two",
            "-a",
            "x86_64",
            "testproject/python-MarkupSafe",
        ],
    )
    .await;
    assert_output(&output, 0, &[DIRTY, CLEAN].concat(), b"");
}

#[tokio::test]
async fn results_reports_verbose_failure_even_when_repository_rows_are_filtered() {
    let server = ScriptedServer::start([get(
        "/build/P/_result?package=pkg&lastbuild=1&code=unresolvable",
        br#"<resultlist>
              <result project="P" repository="r" arch="x86_64" code="blocked" state="blocked" />
              <result project="P" repository="z" arch="x86_64" code="published" state="building">
                <status package="pkg" code="unresolvable"><details>one, two</details></status>
              </result>
            </resultlist>"#,
    )])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &[
            "-v",
            "results",
            "-F",
            "-l",
            "--no-multibuild",
            "-s",
            "unresolvable",
            "--format",
            "%(repository)-4s %(package)s %(status)s %%",
            "P",
            "pkg",
        ],
    )
    .await;
    assert_output(
        &output,
        1,
        b"z    pkg unresolvable: \n      one\n      two %\n",
        b"",
    );
}

#[tokio::test]
async fn results_flavor_xml_retains_status_order_and_reformats_filtered_xml() {
    let server = ScriptedServer::start([
        get(
            "/source/P/pkg/_multibuild?expand=1",
            b"<multibuild><flavor>one</flavor><package>only</package><flavor>two</flavor></multibuild>",
        ),
        get(
            "/build/P/_result?package=pkg&multibuild=1&locallink=1",
            br#"<resultlist><result project='P' repository='r' arch='x86_64' code='published'>
              <status package='pkg:only' code='succeeded'/>
              <status package='pkg:two' code='succeeded'/>
              <status package='pkg:one' code='failed'><details>&quot;failed&quot;</details></status>
            </result><result project='P' repository='elsewhere' arch='x86_64' code='published'>
              <status package='pkg:two' code='disabled'/>
            </result></resultlist>"#,
        ),
    ])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &["results", "--xml", "-M", "on*", "P", "pkg"],
    )
    .await;
    let expected = b"<resultlist>\n  <result project=\"P\" repository=\"r\" arch=\"x86_64\" code=\"published\">\n    <status package=\"pkg:only\" code=\"succeeded\" />\n    <status package=\"pkg:one\" code=\"failed\">\n      <details>\"failed\"</details>\n    </status>\n  </result>\n</resultlist>";
    assert_output(&output, 0, expected, b"");
}

#[tokio::test]
async fn results_csv_quotes_details_and_retains_repository_only_rows() {
    let server = ScriptedServer::start([get(
        "/build/P/_result?package=pkg&multibuild=1&locallink=1",
        br#"<resultlist>
          <result project="P" repository="r" arch="x86_64" code="blocked" state="blocked" />
          <result project="P" repository="z" arch="x86_64" code="published" state="building">
            <status package="pkg" code="failed"><details>missing "dep", abort</details></status>
          </result>
        </resultlist>"#,
    )])
    .await;
    let dir = setup(&server, "");
    let output = invoke(
        &server,
        &dir,
        &[
            "results",
            "--csv",
            "--format",
            "package,project,dirty,code,details",
            "P",
            "pkg",
        ],
    )
    .await;
    assert_output(&output, 0, b"\"\",\"P\",\"True\",\"blocked\",\"\"\n\"pkg\",\"P\",\"False\",\"failed\",\"missing \"\"dep\"\", abort\"\n", b"");
}

#[tokio::test]
async fn project_watch_without_xml_exits_two_after_its_stdout_diagnostic() {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server, "");
    let output = invoke(&server, &dir, &["pr", "-w", "P"]).await;
    assert_output(
        &output,
        2,
        b"Please implement support for osc prjresults --watch without --xml.\n",
        b"",
    );
}

#[tokio::test]
async fn buildlog_tail_tracks_wire_byte_offsets_across_partial_timestamps() {
    let server = ScriptedServer::start([
        get(
            "/build/P/repo/x86_64/pkg:doc/_log?view=entry&last=1&lastsucceeded=1",
            b"<directory><entry size=\"9000\" /></directory>",
        ),
        get(
            "/build/P/repo/x86_64/pkg:doc/_log?nostream=1&start=8990&last=1&lastsucceeded=1",
            b"[  0.",
        ),
        get(
            "/build/P/repo/x86_64/pkg:doc/_log?nostream=1&start=8995&last=1&lastsucceeded=1",
            b"20] first\x00\n[1] \x1b[2Jsecond\nlast",
        ),
        get(
            "/build/P/repo/x86_64/pkg:doc/_log?nostream=1&start=9025&last=1&lastsucceeded=1",
            b"",
        ),
    ])
    .await;
    let dir = setup(&server, "buildlog_strip_time=1");
    let url = format!("{}/build/P/repo/x86_64/pkg/_log", server.uri());
    let output = invoke(
        &server,
        &dir,
        &[
            "rblt",
            "-o",
            "10",
            "-l",
            "--last-succeeded",
            "-M",
            "doc",
            &url,
        ],
    )
    .await;
    assert_output(&output, 0, b"first\nsecond\nlast", b"");
}

#[tokio::test]
async fn buildlog_missing_arch_shows_only_valid_repositories() {
    let server = ScriptedServer::start([
        get(
            "/source/P/pkg/_meta",
            b"<package name=\"pkg\" project=\"P\"><build><disable repository=\"skip\" /></build></package>",
        ),
        get(
            "/source/P/_meta",
            b"<project name=\"P\"><repository name=\"fast\"><arch>x86_64</arch></repository><repository name=\"skip\"><arch>s390x</arch></repository><repository name=\"slowest\"><arch>aarch64</arch></repository></project>",
        ),
    ])
    .await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    let output = invoke(&server, &dir, &["bl", "fast"]).await;
    assert_output(
        &output,
        2,
        b"Valid arguments for this package are:\n\nfast     x86_64\nslowest  aarch64\n",
        b"Missing arguments\n",
    );
}

#[tokio::test]
async fn rebuild_infers_package_and_rebuilds_sorted_flavors_with_filters() {
    let server = ScriptedServer::start([
        get(
            "/source/P/pkg/_multibuild?expand=1",
            b"<multibuild><package>zip</package><flavor>doc</flavor></multibuild>",
        ),
        ScriptedStep::new(
            "POST",
            "/build/P?cmd=rebuild&package=pkg&repository=repo&arch=x86_64&code=failed",
            200,
            b"<status code=\"ok\"/>",
        ),
        ScriptedStep::new(
            "POST",
            "/build/P?cmd=rebuild&package=pkg:doc&repository=repo&arch=x86_64&code=failed",
            200,
            b"<status code=\"done\"/>",
        ),
        ScriptedStep::new(
            "POST",
            "/build/P?cmd=rebuild&package=pkg:zip&repository=repo&arch=x86_64&code=failed",
            200,
            b"<status code=\"ok\"/>",
        ),
    ])
    .await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    let output = invoke(
        &server,
        &dir,
        &["rebuildpac", "-M", "*", "-f", "-r", "repo", "-a", "x86_64"],
    )
    .await;
    assert_output(&output, 0, b"ok\ndone\nok\n", b"");
}

#[tokio::test]
async fn rebuild_accepts_paired_positionals_and_flag_overrides() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/build/P?cmd=rebuild&package=pkg&repository=override&arch=x86_64",
        200,
        b"<status code=\"ok\"/>",
    )])
    .await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    let output = invoke(
        &server,
        &dir,
        &["rebuild", "./.", "repo/x86_64", "--repo", "override"],
    )
    .await;
    assert_output(&output, 0, b"ok\n", b"");
}

#[tokio::test]
async fn rebuild_reports_positional_syntax_errors_before_working_copy_errors() {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server, "");
    for (args, code, stderr) in [
        (
            &["rebuild", "P/pkg/extra"][..],
            1,
            &b"*** Error: Argument doesn't match the '<project>/<package>' pattern: P/pkg/extra\n"[..],
        ),
        (
            &["rebuild", "./.", "repo/arch/extra"][..],
            1,
            &b"*** Error: Argument doesn't match the '<repository>/<arch>' pattern: repo/arch/extra\n"[..],
        ),
        (
            &["rebuild", "./.", "repo/arch", "extra"][..],
            2,
            &b"Unexpected args: extra\n"[..],
        ),
    ] {
        let output = invoke(&server, &dir, args).await;
        assert_output(&output, code, b"", stderr);
    }
}

#[tokio::test]
async fn rebuild_rejects_package_placeholder_outside_checkout() {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server, "");
    let output = invoke(&server, &dir, &["rebuild", "--all", "P/."]).await;
    let stderr = format!(
        "Directory '{}' is not a working copy\n",
        dir.path().display()
    );
    assert_output(&output, 1, b"", stderr.as_bytes());
}

#[tokio::test]
async fn buildconfig_preserves_bytes_in_checkout_and_explicit_forms() {
    let config = b"Macros:\r\n%_vendor obsr\r\n:Macros";
    for args in [
        &["buildconfig", "repo"][..],
        &["buildconfig", "P", "repo"][..],
        &["buildconfig", "P", "pkg", "repo", "x86_64"][..],
    ] {
        let server = ScriptedServer::start([get("/build/P/repo/_buildconfig", config)]).await;
        let dir = setup(&server, "");
        if args.len() == 2 {
            package_checkout(&dir, &server);
        }
        assert_output(&invoke(&server, &dir, args).await, 0, config, b"");
    }
}

#[tokio::test]
async fn buildinfo_explicit_target_reads_remote_xml_even_with_local_recipe() {
    let xml = b"<buildinfo>\n  <error>unresolvable: pkg</error>\n</buildinfo>";
    let server =
        ScriptedServer::start([get("/build/P/repo/x86_64/pkg:flavor/_buildinfo", xml)]).await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    fs::write(dir.path().join("pkg.spec"), "Name: pkg\n").expect("write local recipe");
    let output = invoke(
        &server,
        &dir,
        &["buildinfo", "-M", "flavor", "P/pkg", "repo/x86_64"],
    )
    .await;
    assert_output(&output, 0, xml, b"");
}

#[tokio::test]
async fn buildinfo_without_a_local_recipe_uses_the_configured_repository() {
    let xml = b"<buildinfo/>";
    let server = ScriptedServer::start([
        get(
            "/source/P/_meta",
            br#"<project name="P"><repository name="standard"><arch>x86_64</arch></repository><repository name="custom"><arch>x86_64</arch></repository></project>"#,
        ),
        get("/build/P/custom/x86_64/pkg/_buildinfo", xml),
    ])
    .await;
    let dir = setup(&server, "build_repository=custom\n");
    package_checkout(&dir, &server);
    let output = invoke(&server, &dir, &["buildinfo", "x86_64"]).await;
    assert_output(&output, 0, xml, b"");
}

#[tokio::test]
async fn buildinfo_checkout_posts_the_selected_spec_without_archive_overhead() {
    let spec = b"Name: selected\nVersion: 1\n";
    let xml = b"<buildinfo><package>pkg</package></buildinfo>";
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/build/P/repo/x86_64/pkg/_buildinfo",
        200,
        xml,
    )
    .with_body(spec, false)])
    .await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    fs::write(dir.path().join("pkg.spec"), "Name: pkg\n").expect("write general recipe");
    fs::write(dir.path().join("pkg-repo.spec"), spec).expect("write repository recipe");
    let output = invoke(&server, &dir, &["buildinfo", "repo", "x86_64"]).await;
    assert_output(&output, 0, xml, b"");
}

#[tokio::test]
async fn buildinfo_upload_keeps_the_recipe_first_and_respects_its_directory() {
    // Byte-for-byte osc CpioWrite records, including name/data and 512-byte padding.
    let mut archive = concat!(
        "070701",
        "00000000",
        "000081A4",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "0000000A",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000009",
        "00000000",
        "pkg.spec\0\0",
        "Name: pkg\n\0\0",
        "070701",
        "00000000",
        "000081A4",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000007",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "0000000B",
        "00000000",
        "macros.inc\0\0\0\0",
        "%foo 1\n\0",
        "070701",
        "00000000",
        "000081A4",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "0000000B",
        "00000000",
        "TRAILER!!!\0\0\0\0"
    )
    .as_bytes()
    .to_vec();
    archive.resize(512, 0);
    let xml = b"<buildinfo><package>pkg</package></buildinfo>";
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/build/P/repo/x86_64/pkg/_buildinfo",
        200,
        xml,
    )
    .with_body(archive, false)])
    .await;
    let dir = setup(&server, "");
    let recipes = dir.path().join("local");
    fs::create_dir(&recipes).expect("create recipe directory");
    fs::write(recipes.join("pkg.spec"), "Name: pkg\n").expect("write recipe");
    fs::write(recipes.join("macros.inc"), "%foo 1\n").expect("write sibling include");
    fs::write(dir.path().join("ignored.inc"), "unused").expect("write unrelated include");
    let output = invoke(
        &server,
        &dir,
        &["buildinfo", "P", "pkg", "repo", "x86_64", "local/pkg.spec"],
    )
    .await;
    assert_output(&output, 0, xml, b"");
}

#[tokio::test]
async fn buildinfo_does_not_retry_with_remote_sources_for_unsupported_local_recipe() {
    let server = ScriptedServer::start([]).await;
    let dir = setup(&server, "");
    package_checkout(&dir, &server);
    fs::write(dir.path().join("pkg.dsc"), "Format: 3.0 (native)\n").expect("write local recipe");
    let output = invoke(&server, &dir, &["buildinfo", "repo", "x86_64"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("only .spec is supported"),
        "{output:?}"
    );
}
