#![cfg(target_os = "linux")]

#[path = "../src/bin/layer_fetch/mod.rs"]
mod layer_fetch;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use layer_fetch::wire::{FetchFailure, FetchLimits, FetchRequest, FetchResult};
use obsr_egress::testing::allows_path;
use obsr_model::scm::{CommitSha, CredentialScope, ScmUrl};
use obsr_storage_client::v1::layers::{
    LAYER_MANIFEST_VERSION, LayerEntry, LayerEntryKind, LayerManifest,
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[path = "layer_sync/git_https.rs"]
mod git_https;
#[path = "scmsync/bridge.rs"]
mod scmsync;

use git_https::{GitHttps, Route, git};

const REPO: &str = "/layer.git";
const OTHER_REPO: &str = "/layer.git-sibling";
const REDIRECT_REPO: &str = "/redirect.git";
const UPSTREAM_SECRET: &str = "obsr-fixture-upstream-token-7e78e5";
const CHILD_DIR: &str = "OBSR_TEST_LAYER_FETCH_DIR";
const SHARED: &[u8] = b"#!/bin/sh\nexit 0\n";
const BINARY: &[u8] = b"layer\x00data\xff\r\n";

#[tokio::test]
async fn public_tunnel_preserves_snapshot_and_reports_unchanged() {
    let repo = Repository::new("sha1");
    let https = GitHttps::start(repo.root.path(), Route::Public).await;

    let fetched = fetch(&https, REPO, Some("refs/tags/layer-v1"), None).await;
    repo.assert_snapshot(&fetched);

    let unchanged = fetch(&https, REPO, None, Some(&repo.commit)).await;
    assert_eq!(
        unchanged.result(),
        FetchResult::Unchanged {
            commit: repo.commit.clone(),
        }
    );
    unchanged.assert_result_only();

    let requests = https.requests();
    assert!(requests.iter().any(|request| request.advertises(REPO)));
    assert!(requests.iter().any(|request| request.uploads(REPO)));
    assert!(
        requests
            .iter()
            .all(|request| !request.has_auth && !request.proxy_auth),
        "the public origin must not see origin or proxy credentials: {requests:?}"
    );
}

#[tokio::test]
async fn private_https_reads_pinned_commit_but_denies_push_other_repo_and_redirect() {
    let repo = Repository::new("sha256");
    let https = GitHttps::start(repo.root.path(), Route::Authenticated).await;

    let fetched = fetch(&https, REPO, Some(repo.commit.as_str()), None).await;
    repo.assert_snapshot(&fetched);

    let requests = https.requests();
    assert!(requests.iter().any(|request| request.advertises(REPO)));
    assert!(requests.iter().any(|request| request.uploads(REPO)));
    assert!(
        requests
            .iter()
            .all(|request| request.expected_auth && !request.proxy_auth),
        "the private origin should receive only the configured origin credential: {requests:?}"
    );

    let push = https
        .push(&repo.source, REPO, "HEAD:refs/heads/fixture-pushed")
        .await;
    let logs = [&push.stdout[..], &push.stderr[..]];
    assert_no_upstream_secret(logs);
    assert!(!push.status.success(), "private Git push must be denied");
    assert!(
        String::from_utf8_lossy(&push.stderr).contains("403"),
        "push must be denied by the proxy's HTTP policy: {}",
        String::from_utf8_lossy(&push.stderr)
    );
    assert_eq!(
        https.requests().len(),
        requests.len(),
        "push must not reach the HTTPS origin"
    );

    let other = fetch(&https, OTHER_REPO, None, None).await;
    assert_eq!(
        other.result(),
        FetchResult::Failed(FetchFailure::AccessDenied)
    );
    other.assert_result_only();
    assert_eq!(
        https.requests().len(),
        requests.len(),
        "the other repository must not be contacted"
    );

    let redirect = fetch(&https, REDIRECT_REPO, None, None).await;
    assert_eq!(
        redirect.result(),
        FetchResult::Failed(FetchFailure::FetchFailed)
    );
    redirect.assert_result_only();
    let after_redirect = https.requests();
    let [request] = &after_redirect[requests.len()..] else {
        panic!("expected exactly one request to the redirecting repository: {after_redirect:?}");
    };
    assert!(request.advertises(REDIRECT_REPO));
    assert!(request.expected_auth && !request.proxy_auth);
    assert_eq!(
        https.redirect_lookups(),
        0,
        "Git must not follow the redirect even to a routable public origin"
    );
}

#[tokio::test]
async fn private_git_accepts_an_upstream_upgrade_advertisement() {
    let repo = Repository::new("sha1");
    let https = GitHttps::start(repo.root.path(), Route::AdvertisesUpgrade).await;
    let fetched = fetch(&https, REPO, Some("main"), None).await;
    repo.assert_snapshot(&fetched);
}

#[tokio::test]
async fn private_git_preserves_a_compressed_upload_pack_request() {
    let repo = Repository::new("sha1");
    // Git v2 expands a short branch name into several ref-prefix lines.
    let branch = "long-ref-".repeat(20);
    let bare = repo.root.path().join(REPO.trim_start_matches('/'));
    git_ok(git(&bare).args(["branch", &branch, repo.commit.as_str()]));
    let https = GitHttps::start(repo.root.path(), Route::Authenticated).await;
    let fetched = fetch(&https, REPO, Some(&branch), None).await;
    repo.assert_snapshot(&fetched);
    assert!(
        https
            .requests()
            .iter()
            .any(|request| request.uploads(REPO) && request.expected_auth && request.gzip),
        "the authenticated origin must receive a gzip-encoded Git request"
    );
}

struct Repository {
    root: TempDir,
    source: PathBuf,
    commit: CommitSha,
}

impl Repository {
    fn new(format: &str) -> Self {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("create Git fixture directory");
        let source = root.path().join("source");
        fs::create_dir(&source).expect("create source directory");
        git_ok(
            git(&source)
                .args(["init", "--initial-branch=main", "--template="])
                .arg(format!("--object-format={format}")),
        );
        git_ok(git(&source).args(["commit", "--allow-empty", "-m", "Parent commit"]));

        fs::write(source.join("plain"), SHARED).expect("write regular fixture blob");
        fs::write(source.join("run"), SHARED).expect("write executable fixture blob");
        fs::create_dir(source.join("nested")).expect("create nested tree");
        fs::write(source.join("nested/data"), BINARY).expect("write binary fixture blob");
        symlink("nested/data", source.join("link")).expect("create fixture symlink");
        git_ok(git(&source).args(["add", "."]));
        git_ok(git(&source).args(["update-index", "--chmod=+x", "run"]));
        git_ok(git(&source).args([
            "commit",
            "-m",
            "Fixture subject",
            "-m",
            "Retain the original author, parent and message.",
        ]));
        git_ok(git(&source).args(["tag", "-a", "layer-v1", "-m", "Layer release"]));

        let sha = git_ok(git(&source).args(["rev-parse", "HEAD"]));
        let commit = std::str::from_utf8(&sha)
            .expect("Git commit is ASCII")
            .trim_end()
            .parse()
            .expect("valid fixture commit");
        for path in [REPO, OTHER_REPO] {
            let bare = root.path().join(path.trim_start_matches('/'));
            git_ok(
                git(&source)
                    .args(["clone", "--bare", "--no-local", "--", "."])
                    .arg(&bare),
            );
            // A push would be supported by the upstream repository if the proxy allowed it.
            git_ok(git(&bare).args(["config", "http.receivepack", "true"]));
        }

        Self {
            root,
            source,
            commit,
        }
    }

    fn assert_snapshot(&self, fetch: &Fetch) {
        assert_eq!(
            fetch.result(),
            FetchResult::Fetched {
                commit: self.commit.clone(),
            }
        );
        let commit = git_ok(git(&self.source).args(["cat-file", "commit", self.commit.as_str()]));
        assert_eq!(fetch.read("commit"), commit, "raw commit bytes changed");

        let manifest: LayerManifest =
            serde_json::from_slice(&fetch.read("manifest.json")).expect("read layer manifest");
        manifest.validate().expect("valid snapshot manifest");
        let kind = |data: &[u8], executable| {
            let sha256 = hex::encode(Sha256::digest(data))
                .parse()
                .expect("valid content hash");
            let size = data.len() as u64;
            if executable {
                LayerEntryKind::Exec { sha256, size }
            } else {
                LayerEntryKind::File { sha256, size }
            }
        };
        let entry = |path: &str, kind| LayerEntry {
            path: path.parse().expect("valid fixture tree path"),
            kind,
        };
        assert_eq!(
            manifest,
            LayerManifest {
                version: LAYER_MANIFEST_VERSION,
                entries: vec![
                    entry(
                        "link",
                        LayerEntryKind::Symlink {
                            target: "nested/data".into(),
                        },
                    ),
                    entry("nested/data", kind(BINARY, false)),
                    entry("plain", kind(SHARED, false)),
                    entry("run", kind(SHARED, true)),
                ],
            }
        );
        assert_eq!(
            fetch.read("blobs"),
            [BINARY, SHARED].concat(),
            "blob stream must retain exact bytes and share the identical file contents"
        );
    }
}

fn git_ok(command: &mut Command) -> Vec<u8> {
    let output = command.output().expect("run local Git");
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

struct Fetch(TempDir);

impl Fetch {
    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.path().join("output").join(name)).expect("read fetcher output")
    }

    fn result(&self) -> FetchResult {
        serde_json::from_slice(&self.read("result.json")).expect("read fetcher result")
    }

    fn assert_result_only(&self) {
        let mut entries =
            fs::read_dir(self.0.path().join("output")).expect("list fetcher output directory");
        let result = entries
            .next()
            .expect("missing fetcher result")
            .expect("read fetcher output entry");
        assert_eq!(result.file_name(), "result.json");
        assert!(
            entries.next().is_none(),
            "unexpected output besides result.json"
        );
    }
}

async fn fetch(
    https: &GitHttps,
    repository: &str,
    reference: Option<&str>,
    current: Option<&CommitSha>,
) -> Fetch {
    let root = tempfile::tempdir().expect("create isolated fetcher scratch root");
    for name in ["input", "output", "work"] {
        fs::create_dir(root.path().join(name)).expect("create fetcher scratch directory");
    }
    let request = FetchRequest {
        repository: https.repository(repository).to_string(),
        git_ref: reference.map(str::to_owned),
        current: current.cloned(),
        limits: FetchLimits {
            max_files: 10,
            max_total_bytes: 4096,
            max_file_bytes: 1024,
        },
        proxy_url: https.proxy_url().to_owned(),
        proxy_ca: https.proxy_ca().to_owned(),
        session_token: https.session_token().to_owned(),
        origin_ca: Some(https.client_origin_ca().to_owned()),
        rewritten_ssh: false,
    };
    fs::write(
        root.path().join("input/request.json"),
        serde_json::to_vec(&request).expect("encode fetcher request"),
    )
    .expect("write fetcher request");

    // Use the same entry point as the Job, with temporary mount directories.
    // A separate process lets us check its emitted logs without global capture.
    let exe = std::env::current_exe().expect("resolve fixture test executable");
    let mut command = bounded_command(exe);
    command
        .args(["--exact", "fetcher_child", "--ignored", "--nocapture"])
        .env(CHILD_DIR, root.path());
    let output = run_client(command).await;
    assert_no_upstream_secret([output.stdout.as_slice(), output.stderr.as_slice()]);
    assert!(
        output.status.success(),
        "fetcher process failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_no_secret_in_tree(&root.path().join("input"), &[UPSTREAM_SECRET]);
    for name in ["output", "work"] {
        assert_no_secret_in_tree(
            &root.path().join(name),
            &[UPSTREAM_SECRET, https.session_token()],
        );
    }
    Fetch(root)
}

#[test]
#[ignore = "subprocess entry point for the HTTPS integration tests"]
fn fetcher_child() {
    let root = PathBuf::from(std::env::var_os(CHILD_DIR).expect("fetcher scratch directory"));
    layer_fetch::run(
        &root.join("input"),
        &root.join("output"),
        &root.join("work"),
    )
    .expect("run the layer fetcher");
}

fn bounded_command(program: impl AsRef<OsStr>) -> Command {
    // `timeout` also bounds Git's worker processes if a fixture fails mid-request.
    let mut command = Command::new("/usr/bin/timeout");
    command.args(["--kill-after=2s", "15s"]).arg(program);
    command
}

async fn run_client(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output())
        .await
        .expect("join Git client")
        .expect("run Git client")
}

fn assert_no_upstream_secret<'a>(bytes: impl IntoIterator<Item = &'a [u8]>) {
    for data in bytes {
        assert_no_secrets(data, &[UPSTREAM_SECRET]);
    }
}

fn assert_no_secrets(data: &[u8], secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !data
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "credential unexpectedly present in a Job artifact or log"
        );
    }
}

fn assert_no_secret_in_tree(path: &Path, secrets: &[&str]) {
    for entry in fs::read_dir(path).expect("read fetcher artifact directory") {
        let entry = entry.expect("read fetcher artifact entry");
        let kind = entry.file_type().expect("read fetcher artifact type");
        assert_no_secrets(entry.file_name().as_encoded_bytes(), secrets);
        if kind.is_dir() {
            assert_no_secret_in_tree(&entry.path(), secrets);
        } else if kind.is_symlink() {
            let target = fs::read_link(entry.path()).expect("read artifact symlink target");
            assert_no_secrets(target.as_os_str().as_encoded_bytes(), secrets);
        } else {
            let content = fs::read(entry.path()).expect("read fetcher artifact");
            assert_no_secrets(&content, secrets);
        }
    }
}

proptest! {
    #[test]
    fn credential_scope_and_proxy_agree_on_path_boundaries(
        team in "[a-z][a-z0-9_.-]{0,12}",
        repo in "[a-z][a-z0-9_.-]{0,12}",
        prefix_slash in any::<bool>(),
    ) {
        let base = format!("/{team}/{repo}.git");
        let prefix = if prefix_slash { format!("{base}/") } else { base.clone() };
        let scope = CredentialScope::new("git.example.test", 443, &prefix).expect("valid scope");
        let encoded_team = format!("%{:02X}{}", team.as_bytes()[0], &team[1..]);
        for (path, expected) in [
            (base.clone(), true),
            (format!("{base}/"), true),
            (format!("{base}/info/refs"), true),
            (format!("/{encoded_team}/{repo}.git/git-upload-pack"), true),
            ("/".to_owned(), false),
            (format!("/{team}"), false),
            (format!("{base}-other/info/refs"), false),
            (format!("{base}//info/refs"), false),
            (format!("{base}/../{repo}.git"), false),
            (format!("{base}/%2e/info/refs"), false),
            (format!("{base}%2finfo/refs"), false),
            (format!("{base}/%5Cinfo"), false),
            (format!("{base}/%252finfo"), false),
            (format!("{base}/%ZZ"), false),
            (format!("{base}/%00"), false),
            (format!("{base}/space%20here"), false),
        ] {
            let model = ScmUrl::parse(&format!("https://git.example.test{path}"))
                .is_ok_and(|url| scope.allows(&url));
            let proxy = allows_path(&prefix, &path);
            prop_assert_eq!(model, expected, "model prefix {:?}, path {:?}", prefix, path);
            prop_assert_eq!(proxy, model, "proxy prefix {:?}, path {:?}", prefix, path);
        }
        // The proxy deliberately rejects every encoded dot, including one
        // within a segment that the model can still match safely.
        let encoded_dot = format!("/{team}/{repo}%2egit/info/refs");
        let url = ScmUrl::parse(&format!("https://git.example.test{encoded_dot}"))
            .expect("valid SCM URL");
        prop_assert!(scope.allows(&url), "model path {:?}", encoded_dot);
        prop_assert!(!allows_path(&prefix, &encoded_dot), "proxy path {:?}", encoded_dot);
    }
}
