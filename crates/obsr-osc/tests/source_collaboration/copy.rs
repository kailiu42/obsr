use std::fs::OpenOptions;
use std::io::Write as _;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};

use super::osc;

const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HELLO_MD5: &str = "5d41402abc4b2a76b9719d911017c592";
const WORLD_MD5: &str = "7d793037a0760186574b0282f2f435e7";
const EMPTY_TARGET: &str = r#"<directory rev="0" srcmd5="d41d8cd98f00b204e9800998ecf8427e"/>"#;
const TARGET_HEAD: &str = r#"<directory rev="12" srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"><entry name="world" md5="7d793037a0760186574b0282f2f435e7"/></directory>"#;
const TARGET_LATEST: &str = "/source/Dst/out?rev=latest";
const TARGET_UPLOAD: &str = "/source/Dst/out?rev=upload";
const OK: &str = r#"<directory rev="2"/>"#;
const ONE_BLOB: &str = r#"<directory error="missing"><entry name="hello"/></directory>"#;
const FILELIST: &str = "/source/Dst/out?cmd=commitfilelist&comment=copy";

fn get(path: &str, body: impl AsRef<[u8]>) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, body)
}

fn filelist(entries: &str, reply: &str) -> ScriptedStep {
    ScriptedStep::new("POST", FILELIST, 200, reply)
        .with_body(format!("<directory>{entries}</directory>"), true)
}

fn listing(entries: &str) -> String {
    format!(r#"<directory rev="9" srcmd5="{PIN}">{entries}</directory>"#)
}

fn entry(name: &str, digest: &str) -> String {
    format!(r#"<entry name="{name}" md5="{digest}"/>"#)
}

fn put_blob(name: &str, body: &str, status: u16) -> ScriptedStep {
    ScriptedStep::new(
        "PUT",
        &format!("/source/Dst/out/{name}?rev=repository"),
        status,
        "",
    )
    .with_body(body, false)
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "osc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn resume_after_upload_failure<'a>(output: &'a Output, name: &str) -> &'a str {
    assert!(!output.status.success(), "{output:?}");
    let error = std::str::from_utf8(&output.stderr).expect("osc stderr is UTF-8");
    assert!(
        error.contains(&format!("uploading '{name}' to target")),
        "{error}"
    );
    assert!(error.contains(&format!("source revision {PIN}")), "{error}");
    error
        .split_once("--resume '")
        .and_then(|(_, arg)| arg.split_once('\''))
        .map(|(token, _)| token)
        .unwrap_or_else(|| panic!("upload failure did not include a resume token: {error}"))
}

fn first_put_failure(source_listing: &str, entries: &str) -> [ScriptedStep; 7] {
    [
        get(source_listing, listing(entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(entries, ONE_BLOB),
        get(&format!("/source/Src/pkg/hello?rev={PIN}"), "hello"),
        put_blob("hello", "hello", 503),
    ]
}

#[tokio::test]
async fn server_side_copy_goes_to_target_and_keep_link_implies_expansion() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/source/Dst/out?cmd=copy&oproject=Src&opackage=pkg&orev=7&olinkrev=base&expand=1&keeplink=1&comment=copy",
        200,
        "<revision rev=\"2\"/>",
    )])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args([
            "copypac",
            "-K",
            "-r",
            "7",
            "--linkrev=base",
            "-m",
            "copy",
            "Src/pkg:flavor",
            "Dst/out:another",
        ])
        .output()
        .await
        .expect("invoke osc");
    assert_success(&output);
    assert_eq!(output.stdout, b"<revision rev=\"2\"/>\n");
    server.verify().expect("copy must use only the target POST");
}

#[tokio::test]
async fn server_side_copy_rejects_a_non_revision_receipt() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/source/Dst/pkg?cmd=copy&oproject=Src&opackage=pkg&comment=copy",
        200,
        r#"<status code="failed"><summary>Copy not completed</summary></status>"#,
    )])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-m", "copy", "Src", "pkg", "Dst"])
        .output()
        .await
        .expect("invoke osc");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("reading server-side copy receipt"),
        "{error}"
    );
    server.verify().expect("do not retry the server copy");
}

#[tokio::test]
async fn same_package_requires_expansion_or_an_explicit_immutable_revision() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/source/Src/pkg?cmd=copy&oproject=Src&opackage=pkg&orev=1&comment=copy",
        200,
        "<revision rev=\"2\"/>",
    )])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-r", "latest", "Src", "pkg:flavor", "Src"])
        .output()
        .await
        .expect("invoke osc");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("source and target are the same"));
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-r", "1", "-m", "copy", "Src", "pkg", "Src"])
        .output()
        .await
        .expect("invoke osc");
    assert_success(&output);
    server
        .verify()
        .expect("only the explicitly selected revision may be sent");
}

#[tokio::test]
async fn cross_instance_uses_target_credentials_pins_downloads_and_filters_only_generated_files() {
    // An unverified fixture JWT with a distinct login claim, used only for the
    // source. Its claim must not be sent as the target's informational user.
    const SOURCE_TOKEN: &str = "test.eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJzb3VyY2UifQ.placeholder";
    let source_auth = format!("Bearer {SOURCE_TOKEN}");
    const TARGET_AUTH: &str = concat!("Bearer", " ", "fixture-target-identity");
    const SOURCE_META: &str = r#"
        <package name="pkg" project="Src">
          <title>Package title</title>
          <description>Package description</description>
          <person userid="alice" role="maintainer"/>
          <group groupid="private" role="maintainer"/>
          <access><disable/></access>
        </package>"#;
    const TARGET_META: &str = r#"
        <package name="out" project="Dst">
          <title>Package title</title>
          <description>Package description</description>
        </package>"#;
    const INHERITED_META: &str = r#"<package name="out" project="Linked"/>"#;
    let entries = format!(
        "{}{}{}",
        entry("_multibuild", WORLD_MD5),
        entry("_service", WORLD_MD5),
        entry("hello", HELLO_MD5)
    );
    let source = ScriptedServer::start([
        get(
            "/source/Src/pkg?rev=9&expand=1",
            listing(&format!(
                "{entries}{}",
                entry("_service:x:generated", WORLD_MD5)
            )),
        )
        .with_header("authorization", &source_auth),
        get("/source/Src/pkg/_meta", SOURCE_META).with_header("authorization", &source_auth),
        get(&format!("/source/Src/pkg/hello?rev={PIN}"), "hello")
            .with_header("authorization", &source_auth),
    ])
    .await;
    let target = ScriptedServer::start([
        get("/source/Dst/out/_meta", INHERITED_META).with_header("authorization", TARGET_AUTH),
        get("/source/Dst/out/_meta", INHERITED_META).with_header("authorization", TARGET_AUTH),
        ScriptedStep::new("PUT", "/source/Dst/out/_meta", 200, "")
            .with_body(TARGET_META, true)
            .with_header("authorization", TARGET_AUTH),
        get(TARGET_LATEST, EMPTY_TARGET).with_header("authorization", TARGET_AUTH),
        get(TARGET_UPLOAD, EMPTY_TARGET).with_header("authorization", TARGET_AUTH),
        filelist(
            &entries,
            r#"<directory error="missing"><entry name="hello"/><entry name="hello"/></directory>"#,
        )
        .with_header("authorization", TARGET_AUTH),
        put_blob("hello", "hello", 200).with_header("authorization", TARGET_AUTH),
        get(TARGET_LATEST, EMPTY_TARGET).with_header("authorization", TARGET_AUTH),
        get(TARGET_UPLOAD, EMPTY_TARGET).with_header("authorization", TARGET_AUTH),
        filelist(&entries, OK).with_header("authorization", TARGET_AUTH),
    ])
    .await;
    let (dir, mut cmd) = osc(&source.uri());
    let config = OpenOptions::new()
        .append(true)
        .open(dir.path().join("oscrc"))
        .expect("open test oscrc");
    writeln!(
        &config,
        "[{}]\naliases=destination\nallow_http=1\noidc_token_store=file\nhttp_headers=Authorization: {TARGET_AUTH}",
        target.uri()
    )
    .expect("add target identity");
    let output = cmd
        .env("OSC_ACCESS_TOKEN", SOURCE_TOKEN)
        .args([
            "copypac",
            "-t",
            "destination",
            "-m",
            "copy",
            "-r",
            "9",
            "Src",
            "pkg",
            "Dst",
            "out",
        ])
        .output()
        .await
        .expect("invoke osc");
    assert_success(&output);
    assert_eq!(output.stdout, b"Done.\n");
    source.verify().expect("pinned source requests only");
    target
        .verify()
        .expect("isolated target requests and metadata");
}

#[tokio::test]
async fn copy_stops_if_another_writer_creates_the_target_during_metadata_preflight() {
    let entries = entry("hello", HELLO_MD5);
    let server = ScriptedServer::start([
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        ScriptedStep::new("GET", "/source/Dst/out/_meta", 404, ""),
        get(
            "/source/Src/pkg/_meta",
            r#"<package name="pkg" project="Src"/>"#,
        ),
        get(
            "/source/Dst/out/_meta",
            r#"<package name="out" project="Dst"><title>Created concurrently</title></package>"#,
        ),
    ])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"])
        .output()
        .await
        .expect("invoke osc");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("target metadata changed"));
    server
        .verify()
        .expect("never write to the concurrent target");
}

#[tokio::test]
async fn client_copy_never_submits_a_manifest_over_an_existing_upload() {
    let entries = entry("hello", HELLO_MD5);
    let server = ScriptedServer::start([
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(
            TARGET_UPLOAD,
            r#"<directory rev="upload" srcmd5="upload"/>"#,
        ),
    ])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"])
        .output()
        .await
        .expect("invoke osc");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("checking target sources before submitting file list:")
            && error.contains("upload"),
        "{error}"
    );
    assert!(error.contains(&format!("source revision {PIN}")), "{error}");
    server
        .verify()
        .expect("never send a manifest over staged sources");
}

#[tokio::test]
async fn client_copy_never_finalizes_if_target_head_advances_or_an_upload_appears() {
    // A new revision with the same files must still be treated as a change.
    let advanced_head = TARGET_HEAD.replace(r#"rev="12""#, r#"rev="13""#);
    let entries = entry("hello", HELLO_MD5);
    let staged = format!(r#"<directory rev="upload" srcmd5="upload">{entries}</directory>"#);
    for (head, upload, reason) in [
        (
            advanced_head.as_str(),
            advanced_head.as_str(),
            "target HEAD changed",
        ),
        (TARGET_HEAD, staged.as_str(), "upload"),
    ] {
        let server = ScriptedServer::start([
            get("/source/Src/pkg?rev=latest", listing(&entries)),
            get("/source/Dst/out/_meta", "<package/>"),
            get(TARGET_LATEST, TARGET_HEAD),
            get(TARGET_UPLOAD, TARGET_HEAD),
            filelist(&entries, ONE_BLOB),
            get(&format!("/source/Src/pkg/hello?rev={PIN}"), "hello"),
            put_blob("hello", "hello", 200),
            get(TARGET_LATEST, head),
            get(TARGET_UPLOAD, upload),
        ])
        .await;
        let (_dir, mut cmd) = osc(&server.uri());
        let output = cmd
            .args(["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"])
            .output()
            .await
            .expect("invoke osc");
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("rechecking target sources before finalizing file list:"),
            "{error}"
        );
        assert!(error.contains(reason), "{error}");
        assert!(error.contains(&format!("source revision {PIN}")), "{error}");
        server
            .verify()
            .expect("never send the final manifest after the target changes");
    }
}

#[tokio::test]
async fn explicit_retry_asks_target_for_remaining_blobs() {
    let entries = format!("{}{}", entry("hello", HELLO_MD5), entry("world", WORLD_MD5));
    let receipt =
        r#"<directory error="missing"><entry name="hello"/><entry name="world"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(&entries, receipt),
        get(&format!("/source/Src/pkg/hello?rev={PIN}"), "hello"),
        put_blob("hello", "hello", 200),
        get(&format!("/source/Src/pkg/world?rev={PIN}"), "world"),
        put_blob("world", "world", 503),
        get(&format!("/source/Src/pkg?rev={PIN}"), listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(
            &entries,
            r#"<directory error="missing"><entry name="world"/></directory>"#,
        ),
        get(&format!("/source/Src/pkg/world?rev={PIN}"), "world"),
        put_blob("world", "world", 200),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(&entries, OK),
    ])
    .await;
    let args = ["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"];
    let (_dir, mut cmd) = osc(&server.uri());
    let failed = cmd.args(args).output().await.expect("invoke osc");
    let token = resume_after_upload_failure(&failed, "world");
    let (_dir, mut retry) = osc(&server.uri());
    let output = retry
        .args(args)
        .args(["--resume", token])
        .output()
        .await
        .expect("resume the interrupted copy");
    assert_success(&output);
    server
        .verify()
        .expect("retry negotiates only remaining blobs");
}

#[tokio::test]
async fn resume_stops_on_first_manifest_success_after_an_ambiguous_put_failure() {
    let entries = entry("hello", HELLO_MD5);
    let server = ScriptedServer::start(
        first_put_failure("/source/Src/pkg?rev=9&expand=1&linkrev=base", &entries)
            .into_iter()
            .chain([
                get(&format!("/source/Src/pkg?rev={PIN}"), listing(&entries)),
                get("/source/Dst/out/_meta", "<package/>"),
                get(TARGET_LATEST, TARGET_HEAD),
                get(TARGET_UPLOAD, TARGET_HEAD),
                // The target received the blob despite the failed PUT response.
                filelist(&entries, r#"<directory rev="13"/>"#),
            ]),
    )
    .await;
    let args = [
        "copypac",
        "-c",
        "-e",
        "--linkrev",
        "base",
        "-m",
        "copy",
        "Src",
        "pkg",
        "Dst",
        "out",
    ];
    let (_dir, mut cmd) = osc(&server.uri());
    let failed = cmd
        .args(args)
        .args(["-r", "9"])
        .output()
        .await
        .expect("invoke osc");
    let token = resume_after_upload_failure(&failed, "hello");
    let (_dir, mut retry) = osc(&server.uri());
    let output = retry
        .args(args)
        .args(["--resume", token])
        .output()
        .await
        .expect("resume the interrupted copy");
    assert_success(&output);
    server
        .verify()
        .expect("use the pinned expanded tree and stop on the first successful manifest");
}

#[tokio::test]
async fn resume_refuses_to_submit_a_manifest_after_target_head_changes() {
    let entries = entry("hello", HELLO_MD5);
    let advanced_head = format!(
        r#"<directory rev="13" srcmd5="cccccccccccccccccccccccccccccccc">{}</directory>"#,
        entry("other.spec", WORLD_MD5)
    );
    let server = ScriptedServer::start(
        first_put_failure("/source/Src/pkg?rev=latest", &entries)
            .into_iter()
            .chain([
                get(&format!("/source/Src/pkg?rev={PIN}"), listing(&entries)),
                get("/source/Dst/out/_meta", "<package/>"),
                get(TARGET_LATEST, &advanced_head),
                get(TARGET_UPLOAD, &advanced_head),
            ]),
    )
    .await;
    let args = ["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"];
    let (_dir, mut cmd) = osc(&server.uri());
    let failed = cmd.args(args).output().await.expect("invoke osc");
    let token = resume_after_upload_failure(&failed, "hello");
    let (_dir, mut retry) = osc(&server.uri());
    let output = retry
        .args(args)
        .args(["--resume", token])
        .output()
        .await
        .expect("resume against the advanced target");
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("target HEAD changed"), "{error}");
    server
        .verify()
        .expect("the retry must not POST a file list over the new HEAD");
}

#[tokio::test]
async fn resume_rejects_a_different_target_package_or_api_without_requests() {
    let entries = entry("hello", HELLO_MD5);
    let original = ScriptedServer::start(first_put_failure(
        "/source/Src/pkg?rev=latest&expand=1",
        &entries,
    ))
    .await;
    let other = ScriptedServer::start([]).await;
    let api = original.uri();
    let other_path = format!("{api}/alternate");
    let other_origin = other.uri();
    let args = ["copypac", "-c", "-e", "-m", "copy", "Src", "pkg", "Dst"];
    let (_dir, mut cmd) = osc(&api);
    let failed = cmd
        .args(args)
        .arg("out")
        .output()
        .await
        .expect("invoke osc");
    let token = resume_after_upload_failure(&failed, "hello");

    for (package, new_api) in [
        ("elsewhere", None),
        ("out", Some(other_path.as_str())),
        ("out", Some(other_origin.as_str())),
    ] {
        let (dir, mut retry) = osc(&api);
        retry.args(args).arg(package);
        if let Some(new_api) = new_api {
            let mut config = OpenOptions::new()
                .append(true)
                .open(dir.path().join("oscrc"))
                .expect("open test oscrc");
            writeln!(config, "[{new_api}]\nallow_http=1\noidc_token_store=file")
                .expect("configure alternate target API");
            retry.args(["-t", new_api]);
        }
        let output = retry
            .args(["--resume", token])
            .output()
            .await
            .expect("resume with a different target");
        assert!(!output.status.success(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("source or target does not match the interrupted copy"),
            "target {new_api:?} Dst/{package}: {error}"
        );
    }
    original
        .verify()
        .expect("resume must not contact the source");
    other.verify().expect("resume must not contact another API");
}

#[tokio::test]
async fn malformed_resume_token_is_rejected_without_writes() {
    let server = ScriptedServer::start([]).await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args([
            "copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out", "--resume", "{",
        ])
        .output()
        .await
        .expect("invoke osc with malformed --resume");
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("invalid --resume value"), "{error}");
    server
        .verify()
        .expect("malformed tokens must not contact the API");
}

#[tokio::test]
async fn rejections_neither_upload_unlisted_files_nor_retry_a_failed_final_manifest() {
    let entries = entry("hello", HELLO_MD5);
    let server = ScriptedServer::start([
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(
            &entries,
            r#"<directory error="missing"><entry name="hello"/><entry name="not-listed"/></directory>"#,
        ),
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(&entries, ONE_BLOB),
        get(&format!("/source/Src/pkg/hello?rev={PIN}"), "hello"),
        put_blob("hello", "hello", 200),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(&entries, ONE_BLOB),
    ])
    .await;
    for expected in [
        "unlisted file 'not-listed'",
        "still reports missing files after upload: hello",
    ] {
        let (_dir, mut cmd) = osc(&server.uri());
        let output = cmd
            .args(["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"])
            .output()
            .await
            .expect("invoke osc");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
    server
        .verify()
        .expect("no speculative blob or manifest retries");
}

#[tokio::test]
async fn refuses_to_upload_a_blob_that_does_not_match_the_pinned_manifest() {
    let entries = entry("hello", HELLO_MD5);
    let server = ScriptedServer::start([
        get("/source/Src/pkg?rev=latest", listing(&entries)),
        get("/source/Dst/out/_meta", "<package/>"),
        get(TARGET_LATEST, TARGET_HEAD),
        get(TARGET_UPLOAD, TARGET_HEAD),
        filelist(&entries, ONE_BLOB),
        get(&format!("/source/Src/pkg/hello?rev={PIN}"), "world"),
    ])
    .await;
    let (_dir, mut cmd) = osc(&server.uri());
    let output = cmd
        .args(["copypac", "-c", "-m", "copy", "Src", "pkg", "Dst", "out"])
        .output()
        .await
        .expect("invoke osc");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("verifying source file 'hello': MD5 mismatch"),
        "{stderr}"
    );
    server
        .verify()
        .expect("bad bytes must never be sent to the target");
}
