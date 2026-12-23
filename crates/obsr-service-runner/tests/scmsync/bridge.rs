#[path = "../../src/scmsync/wire.rs"]
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use axum::http::{Method, StatusCode, header, request};
use axum::response::{IntoResponse as _, Response};
use obsr_model::scm::CommitSha;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

use super::git_https::{GitHttps, Route, SECONDARY_HOST, git};
use super::{
    REPO, UPSTREAM_SECRET, assert_no_secret_in_tree, assert_no_secrets, bounded_command, git_ok,
    run_client,
};
use wire::{
    BridgeFailure, BridgeRequest, BridgeResult, BridgeScope, RESULT_BYTES, RESULT_NAME,
    payload_name,
};

const LFS: &[u8] = b"LFS fixture \0\xff\r\n";
const NESTED: &[u8] = b"nested binary \0\xfe";
const REMOTE: &[u8] = b"remote build input \0\x01";
const CONFIG: &[u8] = b"Macros:\n%fixture 1\n:Macros\n";
const ASSET_PATH: &str = "/release/remote.tar.gz";
const LFS_BATCH: &str = "/info/lfs/objects/batch";
const LFS_OBJECTS: &str = "/info/lfs/objects/";
const LFS_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";

// Run after building the source-services target locally:
// OBSR_TEST_SCM_IMAGE=obsr-source-services:test cargo test -p obsr-service-runner \
//   --test layer_sync -- --ignored --exact scmsync::packaged_bridge
// Uses Podman by default; OBSR_TEST_SCM_ENGINE=docker selects a local Docker engine.
#[tokio::test]
#[ignore = "requires the locally built source-services image and a native Linux container engine"]
async fn packaged_bridge() {
    let image = Image::from_env();
    let fixture = Repository::new();
    let https = fixture
        .https(Some(format!("Bearer {UPSTREAM_SECRET}")))
        .await;
    let repository = https.repository(REPO);
    let project_url = format!("{repository}?lfs=0&buildtype=spec#main");
    let package_url = format!("{repository}?subdir=demo&buildtype=spec#main");

    let project = image
        .run(&https, project_url.clone(), BridgeScope::Project, None)
        .await;
    let (commit, files) = project.completed("project at main", &https);
    assert_eq!(commit, fixture.head);
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["_config", "_scmsync.obsinfo", "demo.info", "demo.xml"],
        "_manifest selects demo and omits the tracked ignored directory"
    );
    assert_eq!(files["_config"], CONFIG);
    assert_eq!(files["demo.info"], format!("{}\n", fixture.tree).as_bytes());
    assert_eq!(
        files["demo.xml"],
        format!(
            "<package name=\"demo\">\n<scmsync>{}</scmsync>\n</package>\n",
            package_url.replace('&', "&amp;")
        )
        .as_bytes()
    );
    let info = obsinfo(&files["_scmsync.obsinfo"]);
    assert_eq!(info["commit"], fixture.head.as_str());
    assert_eq!(info["revision"], "main");
    let after_project = https.requests();
    assert!(after_project.iter().any(|request| request.advertises(REPO)));
    assert!(after_project.iter().any(|request| request.uploads(REPO)));
    assert!(
        after_project
            .iter()
            .all(|request| request.advertises(REPO) || request.uploads(REPO)),
        "project scope must not request LFS objects or package assets: {after_project:?}"
    );

    let package = image
        .run(
            &https,
            package_url,
            BridgeScope::Package,
            Some(project_url.clone()),
        )
        .await;
    let (commit, files) = package.completed("demo subdirectory at main", &https);
    assert_eq!(commit, fixture.head, "receipt pins the requested ref");
    assert_eq!(
        files["_service_info"],
        format!("{}\n", fixture.tree).as_bytes(),
        "package _service_info identifies the subdirectory tree"
    );
    let info = obsinfo(&files["_scmsync.obsinfo"]);
    assert_eq!(
        info["commit"],
        fixture.initial.as_str(),
        "package obsinfo identifies the last commit touching the subdirectory, not HEAD"
    );
    assert_eq!(info["revision"], "main");
    assert_eq!(info["subdir"], "demo");
    assert_eq!(info["projectscmsync"], project_url);
    assert_eq!(files["demo.spec"], fixture.spec.as_bytes());
    assert_eq!(
        files["lfs.bin"], LFS,
        "transfer the object, not the pointer"
    );
    assert_eq!(files["remote.tar.gz"], REMOTE);
    assert!(
        files["nested.obscpio"]
            .windows(NESTED.len())
            .any(|bytes| bytes == NESTED),
        "bridge cpio must preserve nested binary file bytes"
    );
    let package_names = files
        .keys()
        .map(String::as_str)
        // Some versions of obs-build leave the asset cache directory for archiving.
        .filter(|name| *name != "build.specials.obscpio")
        .collect::<Vec<_>>();
    assert_eq!(
        package_names,
        [
            "_scmsync.obsinfo",
            "_service_info",
            "demo.spec",
            "lfs.bin",
            "nested.obscpio",
            "remote.tar.gz",
        ]
    );

    let requests = https.requests();
    let package_requests = &requests[after_project.len()..];
    for (method, path) in [
        (Method::POST, format!("{REPO}{LFS_BATCH}")),
        (Method::GET, format!("{REPO}{LFS_OBJECTS}{}", lfs_oid())),
        (Method::GET, ASSET_PATH.to_owned()),
    ] {
        assert!(
            package_requests
                .iter()
                .any(|request| request.method == method && request.path == path),
            "expected {method} {path}; origin received {package_requests:?}"
        );
    }

    let pinned = image
        .run(
            &https,
            format!("{repository}?lfs=0&noobsinfo=1#{}", fixture.initial),
            BridgeScope::Package,
            None,
        )
        .await;
    let (commit, files) = pinned.completed("whole package pinned to initial commit", &https);
    assert_eq!(commit, fixture.initial);
    assert_eq!(
        files["_service_info"],
        format!("{commit}\n").as_bytes(),
        "whole-repository _service_info identifies the pinned commit"
    );
    assert_eq!(files["version.txt"], b"initial\n");
    assert!(
        !files.contains_key("_scmsync.obsinfo"),
        "noobsinfo was ignored"
    );
    assert!(!files.contains_key(".git"), "Git metadata was exported");
    let all_requests = https.requests();
    assert!(
        all_requests[requests.len()..]
            .iter()
            .all(|request| request.advertises(REPO) || request.uploads(REPO)),
        "the pinned lfs=0 run must not make LFS or asset requests"
    );
    assert!(
        all_requests.iter().all(|request| {
            !request.proxy_auth
                && if request.path == ASSET_PATH {
                    !request.has_auth
                } else {
                    request.expected_auth
                }
        }),
        "only repository operations may get the upstream credential: {all_requests:?}"
    );

    let anonymous = fixture.https(None).await;
    let failure = image
        .run(&anonymous, project_url, BridgeScope::Project, None)
        .await;
    assert!(
        matches!(
            failure.result,
            BridgeResult::Failed(BridgeFailure::AccessDenied | BridgeFailure::FetchFailed)
        ),
        "a valid proxy session cannot substitute for missing upstream credentials: {:?}",
        failure.result
    );
    let probes = anonymous.requests();
    assert!(
        !probes.is_empty()
            && probes
                .iter()
                .all(|probe| probe.advertises(REPO) && !probe.has_auth && !probe.proxy_auth),
        "expected anonymous discovery and no fetch: {probes:?}"
    );
}

fn obsinfo(bytes: &[u8]) -> BTreeMap<&str, &str> {
    std::str::from_utf8(bytes)
        .expect("obsinfo is UTF-8")
        .lines()
        .map(|line| line.split_once(": ").expect("obsinfo key and value"))
        .collect()
}

struct Repository {
    root: TempDir,
    initial: CommitSha,
    head: CommitSha,
    tree: CommitSha,
    spec: String,
}

impl Repository {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("create SCM repository fixture");
        let src = root.path().join("source");
        fs::create_dir_all(src.join("demo/nested")).expect("create demo tree");
        fs::create_dir(src.join("ignored")).expect("create unlisted package");
        git_ok(git(&src).args([
            "init",
            "--initial-branch=main",
            "--template=",
            "--object-format=sha1",
        ]));
        let spec = format!(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: Fixture package\nLicense: MIT\n\
             #!RemoteAsset\nSource0: https://{SECONDARY_HOST}{ASSET_PATH}\n\n%description\nFixture.\n"
        );
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize {}\n",
            lfs_oid(),
            LFS.len()
        );
        for (name, bytes) in [
            ("_config", CONFIG),
            ("_manifest", b"packages:\n  - demo\n"),
            (
                "demo/.gitattributes",
                b"lfs.bin filter=lfs diff=lfs merge=lfs -text\n",
            ),
            ("demo/demo.spec", spec.as_bytes()),
            ("demo/lfs.bin", pointer.as_bytes()),
            ("demo/nested/data", NESTED),
            ("ignored/README", b"not selected by _manifest\n"),
            ("version.txt", b"initial\n"),
        ] {
            fs::write(src.join(name), bytes).expect("populate Git fixture");
        }
        git_ok(git(&src).args(["add", "."]));
        git_ok(git(&src).args(["commit", "-m", "Add project and package"]));
        let initial = rev(&src, "HEAD");
        fs::write(src.join("version.txt"), "advanced\n").expect("update outside demo");
        git_ok(git(&src).args(["commit", "-am", "Advance only the project root"]));
        let head = rev(&src, "HEAD");
        let tree = rev(&src, "HEAD:demo");
        let bare = root.path().join(REPO.trim_start_matches('/'));
        git_ok(
            git(&src)
                .args(["clone", "--bare", "--no-local", "--", "."])
                .arg(&bare),
        );
        git_ok(git(&bare).args(["config", "uploadpack.allowFilter", "true"]));
        git_ok(git(&bare).args(["config", "uploadpack.allowAnySHA1InWant", "true"]));
        Self {
            root,
            initial,
            head,
            tree,
            spec,
        }
    }

    async fn https(&self, authorization: Option<String>) -> GitHttps {
        GitHttps::start(
            self.root.path(),
            Route::Bridge {
                authorization,
                lfs: true,
                extra_response: serve_bridge_assets,
            },
        )
        .await
    }
}

fn rev(repo: &Path, name: &str) -> CommitSha {
    let output = git_ok(git(repo).args(["rev-parse", name]));
    std::str::from_utf8(&output)
        .expect("Git object ID is ASCII")
        .trim_end()
        .parse()
        .expect("valid fixture Git object ID")
}

fn lfs_oid() -> String {
    hex::encode(Sha256::digest(LFS))
}

fn serve_bridge_assets(parts: &request::Parts, bytes: &[u8]) -> Option<Response> {
    let path = parts.uri.path();
    if path == ASSET_PATH && parts.method == Method::GET {
        return Some(REMOTE.into_response());
    }
    let lfs_path = path.strip_prefix(REPO)?;
    if lfs_path == LFS_BATCH && parts.method == Method::POST {
        let Ok(batch) = serde_json::from_slice::<Value>(bytes) else {
            return Some(StatusCode::BAD_REQUEST.into_response());
        };
        let oid = lfs_oid();
        let objects = json!([{"oid": oid, "size": LFS.len()}]);
        if batch["operation"] != "download" || batch["objects"] != objects {
            return Some(StatusCode::BAD_REQUEST.into_response());
        }
        let host = parts.headers.get(header::HOST)?.to_str().ok()?;
        return Some(
            (
                [(header::CONTENT_TYPE, LFS_MEDIA_TYPE)],
                json!({
                    "transfer": "basic",
                    "objects": [{
                        "oid": oid,
                        "size": LFS.len(),
                        "actions": {
                            "download": { "href": format!("https://{host}{REPO}{LFS_OBJECTS}{oid}") }
                        }
                    }]
                })
                .to_string(),
            )
                .into_response(),
        );
    }
    if parts.method == Method::GET && lfs_path.strip_prefix(LFS_OBJECTS)? == lfs_oid() {
        return Some(([(header::CONTENT_TYPE, "application/octet-stream")], LFS).into_response());
    }
    None
}

struct Image {
    engine: OsString,
    image: OsString,
}

impl Image {
    fn from_env() -> Self {
        Self {
            engine: std::env::var_os("OBSR_TEST_SCM_ENGINE").unwrap_or_else(|| "podman".into()),
            image: std::env::var_os("OBSR_TEST_SCM_IMAGE")
                .expect("set OBSR_TEST_SCM_IMAGE to the locally built source-services image"),
        }
    }

    async fn run(
        &self,
        https: &GitHttps,
        repository: String,
        scope: BridgeScope,
        projectscmsync: Option<String>,
    ) -> Receipt {
        let mounts = tempfile::tempdir().expect("create isolated SCM Job mounts");
        let path = mounts.path();
        for (name, mode) in [("input", 0o755), ("work", 0o777), ("output", 0o777)] {
            let mount = path.join(name);
            fs::create_dir(&mount).expect("create SCM Job mount");
            fs::set_permissions(mount, fs::Permissions::from_mode(mode)).expect("set mount mode");
        }
        let request = BridgeRequest {
            repository,
            projectscmsync,
            scope,
            max_file_bytes: 64 * 1024,
            proxy_url: https.proxy_url().to_owned(),
            proxy_ca: https.proxy_ca().to_owned(),
            session_token: https.session_token().to_owned(),
            origin_ca: Some(https.client_origin_ca().to_owned()),
            rewritten_ssh: false,
        };
        let request_path = path.join("input/request.json");
        let bytes = serde_json::to_vec(&request).expect("encode bridge request");
        assert_no_secrets(&bytes, &[UPSTREAM_SECRET]);
        fs::write(&request_path, bytes).expect("write SCM Job request");
        fs::set_permissions(request_path, fs::Permissions::from_mode(0o644))
            .expect("allow the unprivileged Job to read its request");
        let mut command = bounded_command(&self.engine);
        // Host loopback is only transport to the fixture proxy. The logical origins
        // are .test names mapped to the Git backend only by the proxy's resolver.
        command.args([
            "run",
            "--rm",
            "--pull=never",
            "--network=host",
            "--read-only",
            "--user=65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--workdir=/input",
            "--tmpfs=/tmp:rw,nodev,nosuid,noexec,size=16m,mode=1777",
            "--env=OBSR_FILE_BYTES=262144",
            "--env=OBSR_FILE_COUNT=32",
            "--entrypoint=/bin/sh",
        ]);
        for (name, mode) in [("input", "ro"), ("work", "rw"), ("output", "rw")] {
            command
                .arg("--volume")
                .arg(format!("{}/{name}:/{name}:{mode},Z", path.display()));
        }
        command.arg(&self.image).args([
            "-ec",
            r#"
test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
test ! -e /etc/obs/services/scm-bridge/credentials
test -x /usr/lib/obs/service/obs_scm_bridge
grep -q '^obs-scm-bridge[[:space:]]0\.8\.2[[:space:]]' /usr/share/obsr/source-services/rpms.tsv
exec /usr/bin/obsr-scm-bridge
"#,
        ]);
        let output = run_client(command).await;
        let secrets = [UPSTREAM_SECRET, https.session_token()];
        for log in [&output.stdout, &output.stderr] {
            assert_no_secrets(log, &secrets);
        }
        assert!(
            output.status.success(),
            "{scope:?} bridge invocation failed in {:?}: {}\n{}",
            self.image,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        for name in ["output", "work"] {
            assert_no_secret_in_tree(&path.join(name), &secrets);
        }
        let output = path.join("output");
        let result_bytes = fs::read(output.join(RESULT_NAME)).expect("read bridge receipt");
        assert!(
            result_bytes.len() as u64 <= RESULT_BYTES,
            "oversize receipt"
        );
        let result = serde_json::from_slice(&result_bytes).expect("decode bridge receipt");
        let mut expected = BTreeSet::from([RESULT_NAME.to_owned()]);
        let mut payloads = BTreeMap::new();
        if let BridgeResult::Completed { files, .. } = &result {
            for (index, file) in files.iter().enumerate() {
                let name = payload_name(index);
                let bytes = fs::read(output.join(&name)).expect("read released bridge payload");
                assert_eq!(bytes.len() as u64, file.size, "size of {}", file.name);
                assert_eq!(
                    hex::encode(Sha256::digest(&bytes)),
                    file.sha256.as_str(),
                    "digest of {}",
                    file.name
                );
                expected.insert(name);
                assert!(
                    payloads.insert(file.name.clone(), bytes).is_none(),
                    "duplicate result file {}",
                    file.name
                );
            }
        }
        let actual: BTreeSet<_> = fs::read_dir(output)
            .expect("list bridge output")
            .map(|entry| {
                let entry = entry.expect("read bridge output entry");
                assert!(entry.file_type().expect("read output entry type").is_file());
                entry
                    .file_name()
                    .into_string()
                    .expect("ASCII transport name")
            })
            .collect();
        assert_eq!(expected, actual, "unreceipted output escaped the sandbox");
        Receipt { result, payloads }
    }
}

struct Receipt {
    result: BridgeResult,
    payloads: BTreeMap<String, Vec<u8>>,
}

impl Receipt {
    #[track_caller]
    fn completed(self, case: &str, https: &GitHttps) -> (CommitSha, BTreeMap<String, Vec<u8>>) {
        let BridgeResult::Completed { commit, .. } = self.result else {
            panic!(
                "{case}: expected a completed bridge receipt, got {:?}; origin requests: {:?}",
                self.result,
                https.requests()
            );
        };
        (commit, self.payloads)
    }
}
