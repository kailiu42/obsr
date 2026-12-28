use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::wc::checkout::{CheckoutOptions, init_package, init_project};
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const API: &str = "https://api.example.test";
const FILES: &[u8] = br#"<directory name="pkg" rev="1">
  <entry name="base" md5="d41d8cd98f00b204e9800998ecf8427e" size="0" mtime="1" />
  <entry name="missing" md5="d41d8cd98f00b204e9800998ecf8427e" size="0" mtime="1" />
</directory>"#;

type TestResult = Result<(), Box<dyn Error>>;

fn configure(root: &Path, api: &str) -> TestResult {
    fs::write(
        root.join("oscrc"),
        format!("[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\n"),
    )?;
    Ok(())
}

fn assert_osc(
    root: &Path,
    cwd: &Path,
    args: &[&str],
    code: i32,
    stdout: &str,
    stderr: &str,
) -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", root)
        .env("OSC_CONFIG", root.join("oscrc"))
        .env("XDG_STATE_HOME", root.join("state"))
        .current_dir(cwd)
        .args(args)
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, stdout.as_bytes(), "{args:?}");
    assert_eq!(output.stderr, stderr.as_bytes(), "{args:?}");
    Ok(())
}

#[test]
fn status_verbose_quiet_and_explicit_filename_filters() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    let root = dir.path().join("pkg");
    let package = init_package(
        &root,
        &Url::parse(API)?,
        "P",
        "pkg",
        &CheckoutOptions::default(),
    )?;
    package.store.set_files_raw(FILES)?;
    fs::write(package.store.sources_get_path("base")?, b"")?;
    fs::write(package.store.sources_get_path("missing")?, b"")?;
    fs::write(root.join("base"), b"")?;
    fs::write(root.join("untracked"), b"")?;
    fs::write(root.join("ignored.orig"), b"")?;
    assert_osc(
        dir.path(),
        &root,
        &["st"],
        0,
        "!    missing\n?    untracked\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["status", "-q"],
        0,
        "!    missing\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["-v", "status", "-e"],
        0,
        "     base\n?    ignored.orig\n!    missing\n?    untracked\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["status", "./ignored.orig"],
        0,
        "?    ignored.orig\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        dir.path(),
        &["status", "pkg/missing"],
        0,
        "!    pkg/missing\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["status", "absent"],
        1,
        "",
        "osc: 'absent' is not under version control\n",
    )?;
    Ok(())
}

#[test]
fn add_prefers_local_files_to_source_urls() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    let root = dir.path().join("pkg");
    let package = init_package(
        &root,
        &Url::parse(API)?,
        "P",
        "pkg",
        &CheckoutOptions::default(),
    )?;
    fs::write(root.join("git@.service.in"), b"[Service]\n")?;
    fs::write(root.join("local.git"), b"local source\n")?;
    assert_osc(
        dir.path(),
        &root,
        &["add", "git@.service.in", "local.git"],
        0,
        "A    git@.service.in\nA    local.git\n",
        "",
    )?;
    assert_eq!(
        package.store.to_be_added()?,
        ["git@.service.in", "local.git"]
    );
    Ok(())
}

#[test]
fn add_distinguishes_source_urls_from_missing_git_at_names() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    for url in [
        "git@example.com:org/repo.git",
        "git@example.com:org/repo",
        "git://example.com/repo",
        "https://example.com/repo",
        "http://example.com/repo",
        "ftp://example.com/repo",
        "example.com/repo.git",
    ] {
        assert_osc(
            dir.path(),
            dir.path(),
            &["add", url],
            1,
            "",
            "Adding source URLs is not supported yet.\n",
        )?;
    }
    for name in ["git@missing", "git@missing.git", "git@:repo", "git@host:"] {
        assert_osc(
            dir.path(),
            dir.path(),
            &["add", name],
            1,
            "",
            &format!("file '{name}' does not exist\n"),
        )?;
    }
    Ok(())
}

#[test]
fn project_add_and_remove_outputs_and_tracker_round_trip() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    let root = dir.path().join("P");
    let project = init_project(&root, &Url::parse(API)?, "P", &GeneralOptions::default())?;
    let package = root.join("newdir");
    fs::create_dir_all(package.join("subdir"))?;
    fs::write(package.join("src"), b"new\n")?;
    fs::write(package.join("ignored~"), b"backup\n")?;
    assert_osc(
        dir.path(),
        &root,
        &["add", "newdir"],
        0,
        "A    newdir/../newdir\nskipping directory 'newdir/subdir'\nA    newdir/src\n",
        "",
    )?;
    assert_eq!(project.tracked_packages()?.packages[0].state, "A");
    assert_osc(
        dir.path(),
        &root,
        &["st"],
        0,
        "A    newdir\nA    newdir/src\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["rm", "newdir"],
        0,
        "package 'newdir' has local modifications (see osc st for details)\n",
        "",
    )?;
    assert!(package.exists());
    assert_osc(
        dir.path(),
        &root,
        &["remove", "-f", "newdir"],
        0,
        "D    newdir\n",
        "",
    )?;
    assert!(!package.exists());
    assert!(project.tracked_packages()?.packages.is_empty());
    Ok(())
}

#[test]
fn file_add_force_and_delete_conflict_outputs() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    let root = dir.path().join("pkg");
    let package = init_package(
        &root,
        &Url::parse(API)?,
        "P",
        "pkg",
        &CheckoutOptions::default(),
    )?;
    package.store.set_files_raw(FILES)?;
    fs::write(package.store.sources_get_path("base")?, b"")?;
    fs::write(package.store.sources_get_path("missing")?, b"")?;
    fs::write(root.join("base"), b"local\n")?;
    fs::write(root.join("base.mine"), b"local\n")?;
    fs::write(root.join("base.new"), b"other\n")?;
    fs::write(root.join("ignored.orig"), b"still useful\n")?;
    package.store.set_in_conflict(Some(&["base".to_owned()]))?;
    assert_osc(
        dir.path(),
        &root,
        &["add", "ignored.orig"],
        0,
        "",
        "osc: warning: 'ignored.orig' is excluded from a working copy\n",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["add", "-f", "ignored.orig"],
        0,
        "A    ignored.orig\n",
        "",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["del", "base"],
        1,
        "",
        "'base' has local modifications (use --force to remove this file)\n",
    )?;
    assert!(root.join("base").exists());
    assert!(!root.join("base.mine").exists());
    assert!(!root.join("base.new").exists());
    assert!(!package.store.exists("_in_conflict")?);
    assert_osc(
        dir.path(),
        &root,
        &["delete", "-f", "base"],
        0,
        "D    base\n",
        "",
    )?;
    assert!(!root.join("base").exists());
    assert_eq!(package.store.to_be_deleted()?, ["base"]);
    Ok(())
}

#[test]
fn git_error_names_the_invoked_alias() -> TestResult {
    let dir = tempfile::tempdir()?;
    configure(dir.path(), API)?;
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join(".git"))?;
    assert_osc(
        dir.path(),
        &root,
        &["st"],
        1,
        "",
        "Command 'osc st' is not supported with git. Use 'git status' instead.\n",
    )?;
    assert_osc(
        dir.path(),
        &root,
        &["del", "missing"],
        1,
        "",
        "Command 'osc del' is not supported with git. Use 'git rm' instead.\n",
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_rejects_git_in_a_native_working_copy_before_contacting_obs() -> TestResult {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir()?;
    let api = server.uri();
    configure(dir.path(), &api)?;
    let project = dir.path().join("P");
    let package = project.join("pkg");
    let url = Url::parse(&api)?;
    let project_wc = init_project(&project, &url, "P", &GeneralOptions::default())?;
    let package_wc = init_package(&package, &url, "P", "pkg", &CheckoutOptions::default())?;
    let source = package.join("base");
    fs::write(&source, b"local Git work\n")?;

    for root in [&project, &package] {
        let git = Command::new("git")
            .arg("init")
            .arg("--template=")
            .env_clear()
            .env("HOME", dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .current_dir(root)
            .output()?;
        assert!(
            git.status.success(),
            "{}",
            String::from_utf8_lossy(&git.stderr)
        );
    }

    let manifest = fs::read(package_wc.store.path("_files")?)?;
    let tracker = fs::read(project_wc.store.path("_packages")?)?;
    for (cwd, args) in [
        (package.as_path(), &["update"][..]),
        (dir.path(), &["update", "P/pkg"][..]),
        (dir.path(), &["update", "P/pkg/base"][..]),
        (dir.path(), &["update", "P"][..]),
    ] {
        assert_osc(
            dir.path(),
            cwd,
            args,
            1,
            "",
            "Command 'osc update' is not supported with git. Use 'git pull' instead.\n",
        )?;
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("request log")
            .is_empty()
    );
    assert_eq!(fs::read(source)?, b"local Git work\n");
    assert_eq!(fs::read(package_wc.store.path("_files")?)?, manifest);
    assert_eq!(fs::read(project_wc.store.path("_packages")?)?, tracker);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_migrates_an_empty_project_tracker_once() -> TestResult {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir()?;
    configure(dir.path(), &server.uri())?;
    let url = Url::parse(&server.uri())?;
    let root = dir.path().join("P");
    let project = init_project(&root, &url, "P", &GeneralOptions::default())?;
    init_package(
        &root.join("pkg"),
        &url,
        "P",
        "pkg",
        &CheckoutOptions::default(),
    )?;
    project.store.write_file("_packages", Some(b""))?;
    Mock::given(method("GET"))
        .and(path("/source/P"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<directory><entry name="pkg" /><entry name="remote-only" /></directory>"#,
        ))
        .expect(1)
        .mount(&server)
        .await;
    assert_osc(dir.path(), &root, &["status", "-v"], 0, "     pkg\n", "")?;
    assert_osc(dir.path(), &root, &["status"], 0, "", "")?;
    let tracked = project.tracked_packages()?.packages;
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].name, "pkg");
    assert_eq!(tracked[0].state, " ");
    Ok(())
}
