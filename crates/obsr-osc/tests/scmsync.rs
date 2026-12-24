#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command as GitCommand, Output};

use obsr_osc_core::store::ProjectPackages;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tempfile::TempDir;
use tokio::process::Command;

const GIT_URL: &str = "https://git.example.invalid/repo.git";
const BRANCH: &str = "release/topic";
const GIT_WRAPPER: &str = r#"#!/bin/sh
set -eu
test "$GIT_ALLOW_PROTOCOL" = https
test -z "${OSC_TEST_SECRET+x}"
test -z "${OSC_CONFIG+x}"
printf '%s\n' "$*" >> "$TEST_SCM_GIT_LOG"
# Seed an empty directory after osc's preflight but before checkout can publish.
if [ -n "${TEST_SCM_RACE_TARGET:-}" ] && [ ! -e "$TEST_SCM_RACE_TARGET" ]; then
    mkdir -m 711 "$TEST_SCM_RACE_TARGET"
fi
# Route only the test HTTPS endpoint to the fixture and forbid all network transports.
export GIT_ALLOW_PROTOCOL=file
exec "$TEST_SCM_REAL_GIT" \
    -c "url.$TEST_SCM_REPO_URL.insteadOf=$TEST_SCM_SOURCE" "$@"
"#;

struct Fixture {
    home: TempDir,
    work: PathBuf,
    repo: PathBuf,
    git: PathBuf,
    historical: String,
    branch: String,
    head: String,
}

impl Fixture {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("isolated test home");
        let work = home.path().join("work");
        let repo = home.path().join("repo");
        let bin = home.path().join("bin");
        for dir in [&work, &repo, &bin] {
            fs::create_dir(dir).expect("create fixture directory");
        }
        let wrapper = bin.join("git");
        fs::write(&wrapper, GIT_WRAPPER).expect("write Git wrapper");
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755))
            .expect("make Git wrapper executable");

        let git = std::env::split_paths(&std::env::var_os("PATH").expect("PATH with Git"))
            .find_map(|dir| {
                let path = dir.join("git");
                let executable = path.metadata().ok()?;
                (executable.is_file() && executable.permissions().mode() & 0o111 != 0)
                    .then(|| path.canonicalize().expect("absolute Git executable"))
            })
            .expect("Git executable on PATH");
        let mut fixture = Self {
            home,
            work,
            repo,
            git,
            historical: String::new(),
            branch: String::new(),
            head: String::new(),
        };
        let repo = &fixture.repo;
        fixture.git(repo, &["init", "--template=", "--initial-branch=trunk"]);
        fs::create_dir_all(repo.join("nested/child")).expect("create source subdirectory");
        fixture.historical = fixture.commit("historical");
        fixture.git(repo, &["switch", "-c", BRANCH]);
        fixture.branch = fixture.commit("branch tip");
        fixture.git(repo, &["switch", "trunk"]);
        fixture.head = fixture.commit("default tip");
        fixture
    }

    fn commit(&self, text: &str) -> String {
        let body = format!("{text}\n");
        fs::write(self.repo.join("note"), &body).expect("write source");
        fs::write(self.repo.join("nested/child/note"), &body).expect("write nested source");
        self.git(&self.repo, &["add", "--all"]);
        self.git(&self.repo, &["commit", "-m", text]);
        self.git(&self.repo, &["rev-parse", "HEAD"])
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> String {
        let output = GitCommand::new(&self.git)
            .env_clear()
            .env("HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=OSC Test",
                "-c",
                "user.email=osc@example.invalid",
            ])
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("run fixture Git");
        success(&output);
        String::from_utf8(output.stdout)
            .expect("Git output")
            .trim()
            .to_owned()
    }

    fn osc(&self, server: &ScriptedServer, cwd: &Path) -> Command {
        let home = self.home.path();
        let api = server.uri();
        let config = home.join("oscrc");
        fs::write(
            &config,
            format!("[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\n"),
        )
        .expect("write test oscrc");
        let path =
            std::env::join_paths([home.join("bin"), PathBuf::from("/usr/bin"), "/bin".into()])
                .expect("Git wrapper PATH");
        let repo = url::Url::from_directory_path(&self.repo).expect("Git fixture file URL");
        let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
        command
            .env_clear()
            .current_dir(cwd)
            .env("HOME", home)
            .env("OSC_CONFIG", config)
            .env("OSC_TEST_SECRET", "not for Git")
            .env("XDG_STATE_HOME", home.join("state"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("PATH", path)
            .env("TEST_SCM_REAL_GIT", &self.git)
            .env("TEST_SCM_GIT_LOG", self.git_log())
            .env("TEST_SCM_SOURCE", GIT_URL)
            .env("TEST_SCM_REPO_URL", repo.as_str().trim_end_matches('/'))
            .kill_on_drop(true);
        command
    }

    async fn package_checkout(&self, server: &ScriptedServer, args: &[&str]) -> Output {
        self.osc(server, &self.work)
            .args(["checkout", "-o", "pkg", "P", "pkg"])
            .args(args)
            .output()
            .await
            .expect("osc package checkout")
    }

    fn git_log(&self) -> PathBuf {
        self.home.path().join("git-calls")
    }

    fn assert_no_checkout(&self) {
        assert!(
            fs::read_dir(&self.work)
                .expect("read checkout parent")
                .next()
                .is_none(),
            "checkout left files behind in {}",
            self.work.display(),
        );
    }
}

fn get(path: &str, body: &str) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, body)
}

fn package_meta(name: &str, scm: &str) -> ScriptedStep {
    let scmsync = if scm.is_empty() {
        String::new()
    } else {
        format!("<scmsync>{}</scmsync>", scm.replace('&', "&amp;"))
    };
    get(
        &format!("/source/P/{name}/_meta"),
        &format!(r#"<package project="P" name="{name}"><title/><description/>{scmsync}</package>"#),
    )
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "exit {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn failure(output: &Output) -> &str {
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected osc error: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    std::str::from_utf8(&output.stderr).expect("osc error text")
}

fn contents(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn assert_scm_markers(root: &Path, server: &ScriptedServer, package: bool) {
    let osc = root.join(".osc");
    assert_eq!(contents(osc.join("_project")).trim(), "P");
    assert_eq!(contents(osc.join("_apiurl")).trim(), server.uri());
    assert!(contents(osc.join("_scm")).contains(GIT_URL));
    if package {
        assert_eq!(contents(osc.join("_package")).trim(), "pkg");
    } else {
        assert!(!osc.join("_package").exists());
    }
    assert!(!osc.join("_files").exists());
    assert!(!osc.join("_packages").exists());
}

#[tokio::test]
async fn package_checks_out_default_branch_and_local_commands_suggest_git() {
    let fixture = Fixture::new();
    let server = ScriptedServer::start([package_meta("pkg", GIT_URL)]).await;
    let output = fixture.package_checkout(&server, &[]).await;
    success(&output);
    let pkg = fixture.work.join("pkg");
    assert_scm_markers(&pkg, &server, true);
    assert_eq!(
        fixture.git(&pkg, &["symbolic-ref", "--short", "HEAD"]),
        "trunk"
    );
    assert_eq!(fixture.git(&pkg, &["rev-parse", "HEAD"]), fixture.head);
    assert_eq!(fixture.git(&pkg, &["status", "--porcelain"]), "");

    let child = pkg.join("nested/child");
    for (cwd, file, explicit) in [
        (pkg.as_path(), "note", false),
        (child.as_path(), "note", false),
        (fixture.work.as_path(), "pkg/nested/child/note", true),
    ] {
        for name in ["status", "add", "commit", "diff", "rm"] {
            let mut command = fixture.osc(&server, cwd);
            command.arg(name);
            if name == "commit" {
                command.args(["-m", "must not commit"]);
            }
            if explicit || matches!(name, "add" | "rm") {
                command.arg(file);
            }
            let output = command.output().await.expect("osc local command");
            let stderr = failure(&output);
            assert!(
                stderr.contains(&format!("Command 'osc {name}' is not supported with git"))
                    && stderr.contains(&format!("Use 'git {name}'")),
                "{name} from {} (explicit path: {explicit}): {stderr}",
                cwd.display()
            );
            if name == "commit" {
                assert!(stderr.contains("'git push'"), "{stderr}");
            }
        }
    }
    assert_eq!(fixture.git(&pkg, &["rev-parse", "HEAD"]), fixture.head);
    assert!(
        fixture
            .git(&pkg, &["diff", "--cached", "--name-only"])
            .is_empty()
    );
    assert_eq!(contents(child.join("note")), "default tip\n");
    server.verify().expect("expected OBS requests only");
}

#[tokio::test]
async fn exact_branch_and_commit_are_selected_and_subdir_is_flattened() {
    let fixture = Fixture::new();
    let branch_url = format!("{GIT_URL}#refs/heads/{BRANCH}");
    let commit_url = format!("{GIT_URL}#{}", fixture.historical);
    let subdir_url = format!("{GIT_URL}?subdir=nested&lfs=0#refs/heads/{BRANCH}");
    let server = ScriptedServer::start([
        package_meta("pkg", &branch_url),
        package_meta("pkg", &commit_url),
        package_meta("pkg", &subdir_url),
    ])
    .await;
    for (target, expected, branch) in [
        ("branch", &fixture.branch, BRANCH),
        ("commit", &fixture.historical, "HEAD"),
    ] {
        let output = fixture
            .osc(&server, &fixture.work)
            .args(["co", "-o", target, "P", "pkg"])
            .output()
            .await
            .expect("osc exact checkout");
        success(&output);
        assert_eq!(
            fixture.git(&fixture.work.join(target), &["rev-parse", "HEAD"]),
            *expected,
            "{target} checkout"
        );
        assert_eq!(
            fixture.git(
                &fixture.work.join(target),
                &["rev-parse", "--abbrev-ref", "HEAD"]
            ),
            branch,
        );
    }

    success(&fixture.package_checkout(&server, &[]).await);
    let pkg = fixture.work.join("pkg");
    assert_scm_markers(&pkg, &server, true);
    assert!(!pkg.join(".git").exists());
    assert!(!pkg.join("nested").exists());
    assert!(!pkg.join("note").exists());
    assert_eq!(contents(pkg.join("child/note")), "branch tip\n");
    let output = fixture
        .osc(&server, &pkg.join("child"))
        .arg("status")
        .output()
        .await
        .expect("osc status in flattened checkout");
    assert!(failure(&output).contains("Use 'git status'"));
    server.verify().expect("expected OBS requests only");
}

#[tokio::test]
async fn scmsync_project_clones_once_without_listing_obs_packages() {
    let fixture = Fixture::new();
    let server = ScriptedServer::start([get(
        "/source/P/_meta",
        &format!(
            r#"<project name="P"><title/><description/><scmsync>{GIT_URL}</scmsync></project>"#
        ),
    )])
    .await;
    let output = fixture
        .osc(&server, &fixture.work)
        .args(["checkout", "P"])
        .output()
        .await
        .expect("osc project checkout");
    success(&output);
    let project = fixture.work.join("P");
    assert_scm_markers(&project, &server, false);
    assert_eq!(fixture.git(&project, &["rev-parse", "HEAD"]), fixture.head);
    assert_eq!(
        contents(fixture.git_log())
            .lines()
            .filter(|line| line.split_whitespace().any(|arg| arg == "clone"))
            .count(),
        1
    );
    server.verify().expect("only project metadata is requested");
}

#[tokio::test]
async fn native_project_tracks_both_package_kinds_and_update_skips_git() {
    const PACKAGES: &str = r#"<directory><entry name="pkg"/><entry name="native"/></directory>"#;
    const NATIVE: &str = r#"<directory name="native" rev="1" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"><entry name="note" md5="b1946ac92492d2347c6235b4d2611184" size="6" mtime="1"/></directory>"#;
    let fixture = Fixture::new();
    let server = ScriptedServer::start([
        get("/source/P/_meta", r#"<project name="P"><title/><description/></project>"#),
        get("/source/P", PACKAGES),
        package_meta("pkg", GIT_URL),
        package_meta("native", ""),
        get("/source/P/native?rev=latest", NATIVE),
        get("/source/P/native?rev=latest", NATIVE),
        get("/source/P/native?rev=latest", NATIVE),
        get("/source/P/native/note?rev=1", "hello\n"),
        package_meta("native", ""),
        get("/source/P", PACKAGES),
        get(
            "/source/P?view=info&nofilename=1&package=pkg&package=native",
            r#"<sourceinfolist><sourceinfo package="pkg"/><sourceinfo package="native" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/></sourceinfolist>"#,
        ),
    ])
    .await;
    let output = fixture
        .osc(&server, &fixture.work)
        .args(["co", "P"])
        .output()
        .await
        .expect("osc mixed project checkout");
    success(&output);
    let project = fixture.work.join("P");
    assert_scm_markers(&project.join("pkg"), &server, true);
    assert_eq!(contents(project.join("native/note")), "hello\n");
    let tracker: ProjectPackages =
        obsr_model::xml::from_str(&contents(project.join(".osc/_packages"))).expect("tracker XML");
    let mut tracked: Vec<_> = tracker
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package.state.as_str()))
        .collect();
    tracked.sort_unstable();
    assert_eq!(tracked, [("native", " "), ("pkg", " ")]);

    let local_edit = project.join("pkg/note");
    fs::write(&local_edit, "local edit\n").expect("edit Git source");
    let git_calls = contents(fixture.git_log());
    let output = fixture
        .osc(&server, &project)
        .arg("update")
        .output()
        .await
        .expect("osc mixed project update");
    success(&output);
    let stdout = String::from_utf8(output.stdout).expect("update stdout");
    assert!(
        stdout.contains("Skipping git managed package  pkg"),
        "{stdout}"
    );
    assert_eq!(contents(local_edit), "local edit\n");
    assert_eq!(contents(fixture.git_log()), git_calls);
    server.verify().expect("expected OBS requests only");
}

#[tokio::test]
async fn historical_revision_uses_obsinfo_url_commit_and_subdir() {
    let fixture = Fixture::new();
    let obsinfo = format!(
        "mtime: 1234567890\nurl: {GIT_URL}\ncommit: {}\nrevision: trunk\nsubdir: nested\ntrackingbranch: {BRANCH}\n",
        fixture.historical
    );
    let server = ScriptedServer::start([
        package_meta("pkg", "https://current.example.invalid/current.git#trunk"),
        get("/source/P/pkg/_scmsync.obsinfo?rev=2", &obsinfo),
    ])
    .await;
    success(&fixture.package_checkout(&server, &["-r", "2"]).await);
    let pkg = fixture.work.join("pkg");
    assert_scm_markers(&pkg, &server, true);
    let scm = url::Url::parse(contents(pkg.join(".osc/_scm")).trim()).expect("historical SCM URL");
    assert_eq!(scm.fragment(), Some(fixture.historical.as_str()));
    assert!(
        scm.query_pairs()
            .any(|(key, value)| key == "trackingbranch" && value == BRANCH)
    );
    assert_eq!(contents(pkg.join("child/note")), "historical\n");
    assert!(!pkg.join("note").exists());
    server
        .verify()
        .expect("historical checkout only queries metadata and obsinfo");
}

#[tokio::test]
async fn noobsinfo_uses_metadata_ref_without_an_obs_revision_probe() {
    let fixture = Fixture::new();
    let server = ScriptedServer::start([package_meta(
        "pkg",
        &format!("{GIT_URL}?noobsinfo#{BRANCH}"),
    )])
    .await;
    success(&fixture.package_checkout(&server, &["-r", "2"]).await);
    assert_eq!(
        fixture.git(&fixture.work.join("pkg"), &["rev-parse", "HEAD"]),
        fixture.branch
    );
    server
        .verify()
        .expect("noobsinfo must not probe OBS revision or obsinfo");
}

#[tokio::test]
async fn revision_failures_do_not_start_git_or_create_a_checkout() {
    let fixture = Fixture::new();
    let server = ScriptedServer::start([
        package_meta("pkg", GIT_URL),
        ScriptedStep::new(
            "GET",
            "/source/P/pkg/_scmsync.obsinfo?rev=2",
            404,
            r#"<status code="unknown_file"><summary>No obsinfo for this revision</summary></status>"#,
        ),
        package_meta("pkg", ""),
        get("/source/P/pkg?rev=latest", r#"<directory name="pkg" rev="1"/>"#),
    ])
    .await;
    let missing = fixture.package_checkout(&server, &["-r", "2"]).await;
    assert!(failure(&missing).contains("missing _scmsync.obsinfo"));
    let native = fixture.package_checkout(&server, &["-r", "2"]).await;
    assert!(failure(&native).contains("Revision '2' does not exist"));
    assert!(!fixture.git_log().exists());
    fixture.assert_no_checkout();
    server.verify().expect("expected OBS requests only");
}

#[tokio::test]
async fn malformed_urls_and_refs_never_invoke_git() {
    let fixture = Fixture::new();
    for scm in [
        "-".to_owned(),
        "ext::echo".to_owned(),
        format!("{GIT_URL}#-HEAD"),
        format!("{GIT_URL}#refs/heads/topic%5E0"),
        format!("{GIT_URL}?trackingbranch=foo%40%7B1%7D"),
    ] {
        let server = ScriptedServer::start([package_meta("pkg", &scm)]).await;
        failure(&fixture.package_checkout(&server, &[]).await);
        assert!(!fixture.git_log().exists(), "Git was invoked for {scm:?}");
        fixture.assert_no_checkout();
        server.verify().expect("expected OBS requests only");
    }

    let bad_commit = format!("mtime: 1234567890\nurl: {GIT_URL}\ncommit: HEAD^0\n");
    let server = ScriptedServer::start([
        package_meta("pkg", GIT_URL),
        get("/source/P/pkg/_scmsync.obsinfo?rev=2", &bad_commit),
    ])
    .await;
    failure(&fixture.package_checkout(&server, &["-r", "2"]).await);
    assert!(
        !fixture.git_log().exists(),
        "Git was invoked for a bad obsinfo commit"
    );
    fixture.assert_no_checkout();
    server.verify().expect("expected OBS requests only");
}

#[tokio::test]
async fn bad_subdir_or_reserved_metadata_leaves_no_checkout() {
    let fixture = Fixture::new();
    let repo = &fixture.repo;
    let outside = fixture.home.path().join("outside");
    fs::create_dir(&outside).expect("create outside directory");
    fs::write(outside.join("sentinel"), "outside checkout\n").expect("write outside sentinel");
    fixture.git(repo, &["switch", "-c", "escape"]);
    symlink(&outside, repo.join("nested/outward")).expect("write outward symlink");
    fixture.commit("outward link");
    fixture.git(repo, &["switch", "-c", "blocked", "trunk"]);
    fs::write(repo.join("nested/.osc"), "tracked data, not an osc store\n")
        .expect("write metadata collision");
    fixture.commit("reserved metadata");

    for (suffix, diagnostic) in [
        ("?subdir=missing", "subdir"),
        ("?subdir=nested#escape", "symlink"),
        ("?subdir=nested#blocked", ".osc"),
    ] {
        let server =
            ScriptedServer::start([package_meta("pkg", &format!("{GIT_URL}{suffix}"))]).await;
        let output = fixture.package_checkout(&server, &[]).await;
        let stderr = failure(&output);
        assert!(stderr.contains(diagnostic), "{suffix}: {stderr}");
        fixture.assert_no_checkout();
        server.verify().expect("expected OBS requests only");
    }
    assert_eq!(contents(outside.join("sentinel")), "outside checkout\n");
    assert!(!outside.join(".osc").exists());
}

#[tokio::test]
async fn concurrent_empty_destination_is_not_replaced() {
    let fixture = Fixture::new();
    let server = ScriptedServer::start([package_meta("pkg", GIT_URL)]).await;
    let pkg = fixture.work.join("pkg");
    let output = fixture
        .osc(&server, &fixture.work)
        .args(["co", "-o", "pkg", "P", "pkg"])
        .env("TEST_SCM_RACE_TARGET", &pkg)
        .output()
        .await
        .expect("osc checkout with concurrent target");
    failure(&output);
    assert_eq!(
        pkg.metadata()
            .expect("concurrent destination")
            .permissions()
            .mode()
            & 0o777,
        0o711
    );
    assert!(
        fs::read_dir(&pkg)
            .expect("read concurrent destination")
            .next()
            .is_none()
    );
    let entries = fs::read_dir(&fixture.work)
        .expect("read checkout parent")
        .map(|entry| entry.expect("checkout parent entry").path())
        .collect::<Vec<_>>();
    assert_eq!(entries, [pkg], "staged files must be removed");
    server.verify().expect("expected OBS requests only");
}
