use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

fn get(path: &str, response: impl AsRef<[u8]>) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, response)
}

async fn invoke(server: &ScriptedServer, dir: &TempDir, args: &[&str]) -> Output {
    let root = server.uri();
    fs::write(
        dir.path().join("oscrc"),
        format!("[general]\napiurl={root}\n[{root}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write test oscrc");
    let output = Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .arg("getbinaries")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("run osc getbinaries");
    server.verify().expect("exact API request sequence");
    output
}

#[tokio::test]
async fn project_downloads_each_package_and_keeps_their_logs_separate() {
    let server = ScriptedServer::start([
        get(
            "/source/P?deleted=0",
            br#"<directory><entry name="one"/><entry name="two"/></directory>"#,
        ),
        get(
            "/build/P/repo/x86_64/one",
            br#"<binarylist>
                <binary filename="one-1.rpm" size="3"/>
                <binary filename="one-1.src.rpm"/>
                <binary filename="one-debuginfo-1.rpm"/>
                <binary filename="one-debugsource-1.rpm"/>
                <binary filename="_log" size=""/>
            </binarylist>"#,
        ),
        get("/build/P/repo/x86_64/one/one-1.rpm", [0, 128, 255]),
        get("/build/P/repo/x86_64/one/_log", b"first log\n"),
        get(
            "/build/P/repo/x86_64/two",
            br#"<binarylist>
                <binary filename="two_1.sdeb"/>
                <binary filename="two_1.deb" size="3"/>
                <binary filename="_log"/>
            </binarylist>"#,
        ),
        get("/build/P/repo/x86_64/two/two_1.deb", b"deb"),
        get("/build/P/repo/x86_64/two/_log", b"second log\n"),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let output = invoke(&server, &dir, &["P", "repo", "x86_64"]).await;
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"Creating directory \"binaries\"\n");
    assert_eq!(output.stderr, b"one-1.rpm\n_log\ntwo_1.deb\n_log\n");
    let dest = dir.path().join("binaries");
    assert_eq!(
        fs::read(dest.join("one-1.rpm")).expect("read first package RPM"),
        [0, 128, 255]
    );
    assert_eq!(
        fs::read(dest.join("one/_log")).expect("read first package log"),
        b"first log\n"
    );
    assert_eq!(
        fs::read(dest.join("two_1.deb")).expect("read second package deb"),
        b"deb"
    );
    assert_eq!(
        fs::read(dest.join("two/_log")).expect("read second package log"),
        b"second log\n"
    );
}

#[tokio::test]
async fn quiet_explicit_source_can_be_downloaded_from_a_matching_flavor() {
    let server = ScriptedServer::start([
        get(
            "/source/P/pkg/_multibuild?expand=1",
            br#"<multibuild><flavor>release</flavor><flavor>debug</flavor></multibuild>"#,
        ),
        get(
            "/build/P/repo/x86_64/pkg:release",
            br#"<binarylist>
                <binary filename="pkg-1.rpm"/>
                <binary filename="pkg-1.src.rpm" size="4"/>
            </binarylist>"#,
        ),
        get("/build/P/repo/x86_64/pkg:release/pkg-1.src.rpm", b"spec"),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let output = invoke(
        &server,
        &dir,
        &[
            "P",
            "pkg",
            "repo",
            "x86_64",
            "pkg-1.src.rpm",
            "-d",
            "out/nested",
            "-M",
            "rel*",
            "-q",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    let dest = dir.path().join("out/nested");
    assert_eq!(
        fs::read(dest.join("pkg-1.src.rpm")).expect("read requested source RPM"),
        b"spec"
    );
    assert!(!dest.join("pkg-1.rpm").exists());
}

#[tokio::test]
async fn flavor_globs_use_the_manifest_but_explicit_base_selection_is_independent() {
    for (manifest, base_requested, explicit_base) in [
        (
            r#"<multibuild buildemptyflavor="false"><flavor>debug</flavor><flavor>debug</flavor></multibuild>"#,
            false,
            false,
        ),
        (
            r#"<multibuild buildemptyflavor="true"><package>debug</package></multibuild>"#,
            true,
            false,
        ),
        (
            r#"<multibuild buildemptyflavor="false"><flavor>debug</flavor></multibuild>"#,
            true,
            true,
        ),
    ] {
        let mut steps = vec![get("/source/P/pkg/_multibuild?expand=1", manifest)];
        if base_requested {
            steps.push(get("/build/P/repo/x86_64/pkg", "<binarylist/>"));
        }
        steps.push(get("/build/P/repo/x86_64/pkg:debug", "<binarylist/>"));
        let server = ScriptedServer::start(steps).await;
        let dir = tempfile::tempdir().expect("create CLI sandbox");
        let mut args = vec![
            "P",
            "pkg:debug",
            "repo",
            "x86_64",
            "-q",
            "-d",
            "out",
            "-M",
            "*",
        ];
        if explicit_base {
            args.extend(["-M", ""]);
        }
        let output = invoke(&server, &dir, &args).await;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{manifest}: {:?}",
            output.stderr
        );
    }
}

#[tokio::test]
async fn invalid_flavor_manifest_does_not_request_artifacts() {
    for manifest in [
        r#"<multibuild><flavor>debug</flavor><package>other</package></multibuild>"#,
        r#"<multibuild buildemptyflavor="maybe"><flavor>debug</flavor></multibuild>"#,
    ] {
        let server =
            ScriptedServer::start([get("/source/P/pkg/_multibuild?expand=1", manifest)]).await;
        let dir = tempfile::tempdir().expect("create CLI sandbox");
        let output = invoke(
            &server,
            &dir,
            &["P", "pkg", "repo", "x86_64", "-d", "out", "-M", "*"],
        )
        .await;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{manifest}: {:?}",
            output.stderr
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("_multibuild"));
    }
}

#[tokio::test]
async fn project_download_resolves_flavors_from_the_build_target() {
    let server = ScriptedServer::start([
        get(
            "/source/P?deleted=0",
            br#"<directory><entry name="pkg"/></directory>"#,
        ),
        get(
            "/build/P/repo/x86_64",
            br#"<directory>
            <entry name="removed:release"/><entry name="pkg:debug"/>
            <entry name="pkg"/><entry name="pkg:release"/>
        </directory>"#,
        ),
        get(
            "/build/P/repo/x86_64/pkg:release",
            br#"<binarylist><binary filename="release.rpm" size="3"/></binarylist>"#,
        ),
        get("/build/P/repo/x86_64/pkg:release/release.rpm", b"rpm"),
    ])
    .await;
    let dir = tempfile::tempdir().expect("test directory");
    let output = invoke(&server, &dir, &["-M", "release", "P", "repo", "x86_64"]).await;
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        fs::read(dir.path().join("binaries/release.rpm")).expect("release RPM"),
        b"rpm"
    );
}

#[tokio::test]
async fn project_flavors_filter_the_package_list_before_listing_artifacts() {
    let server = ScriptedServer::start([
        get(
            "/source/P?deleted=0",
            br#"<directory><entry name="pkg"/></directory>"#,
        ),
        get(
            "/build/P/repo/x86_64",
            br#"<directory>
                <entry name="pkg"/>
                <entry name="pkg:release"/>
                <entry name="pkg:debug"/>
            </directory>"#,
        ),
        get(
            "/build/P/repo/x86_64/pkg",
            br#"<binarylist><binary filename="pkg-1.src.rpm" size="1"/></binarylist>"#,
        ),
        get("/build/P/repo/x86_64/pkg/pkg-1.src.rpm", b"a"),
        get(
            "/build/P/repo/x86_64/pkg:release",
            br#"<binarylist><binary filename="pkg-release-debuginfo-1.rpm" size="1"/></binarylist>"#,
        ),
        get(
            "/build/P/repo/x86_64/pkg:release/pkg-release-debuginfo-1.rpm",
            b"b",
        ),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let output = invoke(
        &server,
        &dir,
        &[
            "-q",
            "-M",
            "",
            "-M",
            "rel*",
            "--sources",
            "--debuginfo",
            "P",
            "repo",
            "x86_64",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
    let dest = dir.path().join("binaries");
    assert_eq!(
        fs::read(dest.join("pkg-1.src.rpm")).expect("read base package source RPM"),
        b"a"
    );
    assert_eq!(
        fs::read(dest.join("pkg-release-debuginfo-1.rpm"))
            .expect("read release flavor debuginfo RPM"),
        b"b"
    );
}

#[tokio::test]
async fn short_download_leaves_the_previous_file_intact() {
    let server = ScriptedServer::start([
        get(
            "/build/P/repo/x86_64/pkg",
            br#"<binarylist><binary filename="pkg.rpm" size="10"/></binarylist>"#,
        ),
        get("/build/P/repo/x86_64/pkg/pkg.rpm", b"short"),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let dest = dir.path().join("binaries");
    fs::create_dir(&dest).expect("create binary destination");
    let file = dest.join("pkg.rpm");
    fs::write(&file, b"previous version").expect("seed previously downloaded RPM");

    let output = invoke(&server, &dir, &["-q", "P", "pkg", "repo", "x86_64"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("pkg.rpm"));
    assert_eq!(
        fs::read(file).expect("read previous RPM after failed download"),
        b"previous version"
    );
    assert_eq!(
        fs::read_dir(&dest)
            .expect("list binaries after failed download")
            .count(),
        1
    );
}

#[tokio::test]
async fn exact_multiformat_downloads_preserve_file_names_and_bytes() {
    let listing = br#"<binarylist>
        <binary filename="pkg.dsc"/>
        <binary filename="pkg_1.0.tar.xz"/>
        <binary filename="pkg-dbgsym_1.0_amd64.ddeb"/>
        <binary filename="widget-debug-1-1-x86_64.pkg.tar.zst"/>
        <binary filename="widget-debug-1-1-x86_64.pkg.tar.zst.sig"/>
    </binarylist>"#;
    let files: [(&str, &[u8]); 5] = [
        ("pkg.dsc", include_bytes!("fixtures/multiformat/pkg.dsc")),
        (
            "pkg_1.0.tar.xz",
            include_bytes!("../../obsr-repostore/tests/data/fixture-2.pkg.tar.xz"),
        ),
        (
            "pkg-dbgsym_1.0_amd64.ddeb",
            include_bytes!("../../obsr-repostore/tests/data/widget-dbgsym_1_amd64.deb"),
        ),
        (
            "widget-debug-1-1-x86_64.pkg.tar.zst",
            include_bytes!("../../obsr-repostore/tests/data/widget-debug-1-1-x86_64.pkg.tar.zst"),
        ),
        (
            "widget-debug-1-1-x86_64.pkg.tar.zst.sig",
            &[0x88, 0x00, 0xfe, 0x0a],
        ),
    ];
    for (name, bytes) in files {
        let server = ScriptedServer::start([
            get("/build/P/repo/x86_64/pkg", listing),
            get(&format!("/build/P/repo/x86_64/pkg/{name}"), bytes),
        ])
        .await;
        let dir = tempfile::tempdir().expect("test directory");
        let output = invoke(&server, &dir, &["P", "pkg", "repo", "x86_64", name]).await;
        assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
        assert_eq!(output.stdout, b"Creating directory \"binaries\"\n");
        assert_eq!(output.stderr, format!("{name}\n").as_bytes());
        let destination = dir.path().join("binaries");
        assert_eq!(
            fs::read(destination.join(name)).expect("requested artifact"),
            bytes
        );
        assert_eq!(
            fs::read_dir(destination).expect("binary directory").count(),
            1
        );
    }
}

#[tokio::test]
async fn a_rejected_or_short_detached_signature_keeps_the_previous_download() {
    let name = "widget-1-1-x86_64.pkg.tar.zst.sig";
    let listing = format!(r#"<binarylist><binary filename="{name}" size="4"/></binarylist>"#);
    for status in [200, 403, 404] {
        let server = ScriptedServer::start([
            get("/build/P/repo/x86_64/pkg", &listing),
            ScriptedStep::new(
                "GET",
                &format!("/build/P/repo/x86_64/pkg/{name}"),
                status,
                [0xff, 0],
            ),
        ])
        .await;
        let dir = tempfile::tempdir().expect("test directory");
        let dest = dir.path().join("binaries");
        fs::create_dir(&dest).expect("binary directory");
        let file = dest.join(name);
        let previous = [0x00, 0x01, 0xfe, 0xff];
        fs::write(&file, previous).expect("previous signature");
        let output = invoke(&server, &dir, &["-q", "P", "pkg", "repo", "x86_64", name]).await;
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(name), "{error}");
        if status == 200 {
            assert!(error.contains("size mismatch"), "{error}");
        } else {
            assert!(error.contains(&status.to_string()), "{error}");
        }
        assert_eq!(fs::read(file).expect("previous signature"), previous);
        assert_eq!(fs::read_dir(dest).expect("binary directory").count(), 1);
    }
}

#[tokio::test]
async fn rejects_an_escaping_filename_in_a_binary_listing() {
    let server = ScriptedServer::start([get(
        "/build/P/repo/x86_64/pkg",
        br#"<binarylist><binary filename="../outside.rpm" size="4"/></binarylist>"#,
    )])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let output = invoke(&server, &dir, &["-q", "P", "pkg", "repo", "x86_64"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("filename"));
    assert!(!dir.path().join("outside.rpm").exists());
}

#[tokio::test]
async fn rejects_an_escaping_explicit_filename_without_contacting_the_api() {
    let server = ScriptedServer::start([]).await;
    let dir = tempfile::tempdir().expect("create test directory");
    let output = invoke(
        &server,
        &dir,
        &["P", "pkg", "repo", "x86_64", "../outside.rpm"],
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    assert!(!dir.path().join("binaries").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn does_not_follow_a_package_subdirectory_symlink() {
    let server = ScriptedServer::start([
        get(
            "/source/P?deleted=0",
            br#"<directory><entry name="pkg"/></directory>"#,
        ),
        get(
            "/build/P/repo/x86_64/pkg",
            br#"<binarylist><binary filename="_log"/></binarylist>"#,
        ),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let dest = dir.path().join("binaries");
    fs::create_dir(&dest).expect("create binary destination");
    std::os::unix::fs::symlink(dir.path(), dest.join("pkg")).expect("link package subdirectory");

    let output = invoke(&server, &dir, &["-q", "P", "repo", "x86_64"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a directory"));
    assert!(!dir.path().join("_log").exists());
}
