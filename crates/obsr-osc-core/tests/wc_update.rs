#![cfg(feature = "test-support")]

use std::fs;
use std::path::{Path, PathBuf};

use md5::{Digest as _, Md5};
use obsr_osc_core::api::ApiClient;
use obsr_osc_core::config::{Config, GeneralOptions};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep, xml_equal};
use obsr_osc_core::wc::checkout::{self, CheckoutOptions};
use obsr_osc_core::wc::update::{self, UpdateOptions};
use obsr_osc_core::wc::{FileState, PackageWc, WcError};
use tempfile::TempDir;
use url::Url;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/upstream-wc/update_fixtures"
);
const META: &str = "meta.xml";

fn fixture(name: &str) -> Vec<u8> {
    fs::read(Path::new(FIXTURES).join(name))
        .unwrap_or_else(|err| panic!("cannot read {name}: {err}"))
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("working copy directory");
    for entry in fs::read_dir(from).expect("upstream fixture tree") {
        let entry = entry.expect("upstream fixture entry");
        let to = to.join(entry.file_name());
        if entry.file_type().expect("upstream fixture type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).expect("upstream fixture file");
        }
    }
}

fn get(url: &str, fixture_name: &str) -> ScriptedStep {
    ScriptedStep::new("GET", url, 200, fixture(fixture_name))
}

fn client(server: &ScriptedServer, temp: &TempDir) -> (ApiClient, Url) {
    let url = server.uri();
    let config = temp.path().join("oscrc");
    fs::write(
        &config,
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("oscrc");
    let host = Config::load_with_env(Some(&config), None, &[], None, |_| None)
        .expect("host")
        .active;
    let client = ApiClient::new(host, temp.path().join("state")).expect("HTTP client");
    (client, Url::parse(&url).expect("mock URL"))
}

struct Fixture {
    temp: TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let temp = tempfile::tempdir().expect("fixture directory");
        let root = temp.path().join(name);
        copy_tree(&Path::new(FIXTURES).join("osctest").join(name), &root);
        Self { temp, root }
    }

    fn with_sources(sources: &[(&str, &[u8])]) -> Self {
        let temp = tempfile::tempdir().expect("working copy directory");
        let root = temp.path().join("replay");
        let url = Url::parse("http://localhost").expect("API URL");
        let wc = checkout::init_package(
            &root,
            &url,
            "osctest",
            "replay",
            &CheckoutOptions::default(),
        )
        .expect("package init");
        for &(name, content) in sources {
            fs::write(root.join(name), content).expect("working file");
            fs::write(
                wc.store.sources_get_path(name).expect("pristine path"),
                content,
            )
            .expect("pristine file");
        }
        wc.store
            .set_files_raw(listing(1, sources).as_bytes())
            .expect("current listing");
        Self { temp, root }
    }

    fn pending(&self, manifest: impl AsRef<[u8]>) -> PathBuf {
        let journal = self.root.join(".osc/_in_update");
        fs::create_dir(&journal).expect("journal directory");
        fs::write(journal.join("_files"), manifest).expect("pending manifest");
        journal
    }

    async fn update(
        &self,
        steps: Vec<ScriptedStep>,
        revision: Option<&str>,
        limit: Option<u64>,
        services: bool,
    ) -> (Result<(), WcError>, String) {
        let server = ScriptedServer::start(steps).await;
        let (client, url) = client(&server, &self.temp);
        let remote = Remote::new(&client, &url).expect("remote");
        let wc = PackageWc::open(&self.root).expect("open upstream working copy");
        let mut output = String::new();
        let result = update::update_package(
            &remote,
            &wc,
            Path::new(""),
            &UpdateOptions {
                revision: revision.map(str::to_owned),
                size_limit: limit,
                service_files: services,
                ..UpdateOptions::default()
            },
            &GeneralOptions::default(),
            |line| output.push_str(line),
        )
        .await;
        server
            .verify()
            .expect("expected upstream request transcript");
        (result, output)
    }

    fn list_equals(&self, manifest: &str) {
        let wc = PackageWc::open(&self.root).expect("clean working copy");
        let raw = wc.store.files_raw().expect("final manifest");
        assert!(
            xml_equal(&raw, &fixture(manifest)),
            "manifest differs: {}",
            String::from_utf8_lossy(&raw)
        );
        for item in wc.store.files().expect("manifest").items {
            if let obsr_model::xml::directory::DirectoryItem::Entry(entry) = item {
                let name = entry.name.expect("manifest name");
                let stored = wc.store.sources_get_path(&name).expect("pristine path");
                if entry.skipped.is_some() {
                    assert!(!stored.exists(), "skipped file {name}");
                } else {
                    let hash = Md5::digest(fs::read(stored).expect("pristine file"));
                    let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
                    assert_eq!(
                        hash,
                        entry.md5.expect("manifest digest").as_str(),
                        "pristine file {name}"
                    );
                }
            }
        }
        assert!(!self.root.join(".osc/_in_update").exists());
    }

    fn status(&self, file: &str) -> FileState {
        PackageWc::open(&self.root)
            .expect("updated package")
            .status(file, &GeneralOptions::default())
            .expect("updated file status")
    }

    fn assert_file(&self, path: &str, expected: &[u8]) {
        assert_eq!(
            fs::read(self.root.join(path)).expect("working file"),
            expected,
            "{path}"
        );
    }

    #[cfg(unix)]
    fn set_mode(&self, path: impl AsRef<Path>, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(self.root.join(path), fs::Permissions::from_mode(mode))
            .expect("set file mode");
    }

    #[cfg(unix)]
    fn assert_mode(&self, path: impl AsRef<Path>, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = path.as_ref();
        let actual = fs::symlink_metadata(self.root.join(path))
            .expect("file metadata")
            .permissions()
            .mode();
        assert_eq!(actual & 0o7777, mode, "{}", path.display());
    }
}

fn listing(revision: u64, sources: &[(&str, &[u8])]) -> String {
    use std::fmt::Write as _;

    let mut raw = format!("<directory rev=\"{revision}\">");
    for &(name, content) in sources {
        write!(raw, r#"<entry name="{name}" md5=""#).expect("directory entry name");
        for byte in Md5::digest(content) {
            write!(raw, "{byte:02x}").expect("directory entry checksum");
        }
        write!(raw, r#"" size="{}" mtime="1282054323"/>"#, content.len(),)
            .expect("directory entry");
    }
    raw.push_str("</directory>");
    raw
}

// Request sequence, progress, and resulting manifests from osc/tests/test_update.py.
macro_rules! transcript {
    ($name:ident, $package:literal, $revision:expr, $limit:expr, $services:expr,
        [$($url:literal => $body:expr),+ $(,)?], $manifest:literal, $output:literal $(, $extra:expr)?) => {
        #[tokio::test]
        async fn $name() {
            let fixture = Fixture::new($package);
            let (result, output) = fixture.update(vec![$(get($url, $body)),+], $revision, $limit, $services).await;
            result.expect("update");
            assert_eq!(output, $output);
            fixture.list_equals($manifest);
            $(($extra)(&fixture);)?
        }
    };
}

transcript!(no_changes, "simple", None, None, false, [
    "/source/osctest/simple?rev=latest" => "testUpdateNoChanges_files",
    "/source/osctest/simple/_meta" => META,
], "testUpdateNoChanges_files", "At revision 1.\n");

transcript!(new_file, "simple", Some("2"), None, false, [
    "/source/osctest/simple?rev=2" => "testUpdateNewFile_files",
    "/source/osctest/simple/upstream_added?rev=2" => "testUpdateNewFile_upstream_added",
    "/source/osctest/simple/_meta" => META,
], "testUpdateNewFile_files", "A    upstream_added\nAt revision 2.\n", |f: &Fixture| {
    f.assert_file("upstream_added", &fixture("testUpdateNewFile_upstream_added"));
    #[cfg(unix)]
    f.assert_mode("upstream_added", 0o644);
});

#[tokio::test]
async fn new_file_collides_with_local_file() {
    let f = Fixture::new("simple");
    let original = fs::read(f.root.join("exists")).expect("pre-existing file");
    let (result, output) = f
        .update(
            vec![get(
                "/source/osctest/simple?rev=2",
                "testUpdateNewFileLocalExists_files",
            )],
            Some("2"),
            None,
            false,
        )
        .await;
    let error = result
        .expect_err("new remote file must not overwrite untracked file")
        .to_string();
    assert!(error.contains("failed to add file 'exists'"), "{error}");
    assert!(output.is_empty());
    f.assert_file("exists", &original);
    assert!(f.root.join(".osc/_in_update/_files").is_file());
}

transcript!(deleted_file, "simple", Some("2"), None, false, [
    "/source/osctest/simple?rev=2" => "testUpdateDeletedFile_files",
    "/source/osctest/simple/_meta" => META,
], "testUpdateDeletedFile_files", "D    foo\nAt revision 2.\n", |f: &Fixture| {
    assert!(!f.root.join("foo").exists());
    assert!(!f.root.join(".osc/sources/foo").exists());
});

transcript!(upstream_modified_file, "simple", Some("2"), None, false, [
    "/source/osctest/simple?rev=2" => "testUpdateUpstreamModifiedFile_files",
    "/source/osctest/simple/foo?rev=2" => "testUpdateUpstreamModifiedFile_foo",
    "/source/osctest/simple/_meta" => META,
], "testUpdateUpstreamModifiedFile_files", "U    foo\nAt revision 2.\n", |f: &Fixture| {
    f.assert_file("foo", &fixture("testUpdateUpstreamModifiedFile_foo"));
});

transcript!(merge_conflict, "conflict", Some("2"), None, false, [
    "/source/osctest/conflict?rev=2" => "testUpdateConflict_files",
    "/source/osctest/conflict/merge?rev=2" => "testUpdateConflict_merge",
    "/source/osctest/conflict/_meta" => META,
], "testUpdateConflict_files", "C    merge\nAt revision 2.\n", |f: &Fixture| {
    assert_eq!(f.status("merge"), FileState::Conflict);
    f.assert_file(".osc/_in_conflict", b"merge\n");
    f.assert_file("merge.new", &fixture("testUpdateConflict_merge"));
    let merged = fs::read_to_string(f.root.join("merge")).expect("conflicting merge");
    assert!(merged.contains("<<<<<<< ./merge.mine"), "{merged}");
});

transcript!(already_in_conflict, "already_in_conflict", Some("2"), None, false, [
    "/source/osctest/already_in_conflict?rev=2" => "testUpdateAlreadyInConflict_files",
    "/source/osctest/already_in_conflict/merge?rev=2" => "testUpdateAlreadyInConflict_merge",
    "/source/osctest/already_in_conflict/_meta" => META,
], "testUpdateAlreadyInConflict_files", "skipping 'merge' (this is due to conflicts)\nAt revision 2.\n", |f: &Fixture| {
    f.assert_file(".osc/_in_conflict", b"merge\n");
    f.assert_file("merge", &fixture("osctest/already_in_conflict/merge"));
});

transcript!(local_deletions, "deleted", Some("2"), None, false, [
    "/source/osctest/deleted?rev=2" => "testUpdateLocalDeletions_files",
    "/source/osctest/deleted/foo?rev=2" => "testUpdateLocalDeletions_foo",
    "/source/osctest/deleted/merge?rev=2" => "testUpdateLocalDeletions_merge",
    "/source/osctest/deleted/_meta" => META,
], "testUpdateLocalDeletions_files", "U    foo\nC    merge\nAt revision 2.\n", |f: &Fixture| {
    f.assert_file(".osc/_to_be_deleted", b"foo\n");
    f.assert_file(".osc/_in_conflict", b"merge\n");
    f.assert_file("foo", &fixture("testUpdateLocalDeletions_foo"));
});

#[tokio::test]
async fn restore_from_remote_when_pristine_digest_changed() {
    let f = Fixture::new("restore");
    fs::write(f.root.join(".osc/foo"), b"changed pristine").expect("simulate damaged pristine");
    let (result, output) = f
        .update(
            vec![
                get(
                    "/source/osctest/restore?rev=latest",
                    "testUpdateRestore_files",
                ),
                get("/source/osctest/restore/foo?rev=1", "testUpdateRestore_foo"),
                get("/source/osctest/restore/_meta", META),
            ],
            None,
            None,
            false,
        )
        .await;
    result.expect("restore");
    assert_eq!(output, "Restored 'foo'\nAt revision 1.\n");
    f.list_equals("testUpdateRestore_files");
    f.assert_file("foo", &fixture("testUpdateRestore_foo"));
}

transcript!(restore_from_pristine, "restore", None, None, false, [
    "/source/osctest/restore?rev=latest" => "testUpdateRestore_files",
    "/source/osctest/restore/_meta" => META,
], "testUpdateRestore_files", "Restored 'foo'\nAt revision 1.\n", |f: &Fixture| {
    f.assert_file("foo", &fixture("testUpdateRestore_foo"));
    #[cfg(unix)]
    f.assert_mode("foo", 0o644);
});

transcript!(temporary_size_limit, "limitsize", None, Some(50), false, [
    "/source/osctest/limitsize?rev=latest" => "testUpdateLimitSizeNoChange_filesremote",
    "/source/osctest/limitsize/_meta" => META,
], "testUpdateLimitSizeNoChange_files", "D    bigfile\nAt revision 2.\n", |f: &Fixture| {
    assert!(!f.root.join("bigfile").exists());
    assert!(!f.root.join(".osc/_size_limit").exists());
});

transcript!(persisted_size_limit, "limitsize_local", None, None, false, [
    "/source/osctest/limitsize_local?rev=latest" => "testUpdateLocalLimitSizeNoChange_filesremote",
    "/source/osctest/limitsize_local/_meta" => META,
], "testUpdateLocalLimitSizeNoChange_files", "D    bigfile\nD    merge\nAt revision 2.\n", |f: &Fixture| {
    assert_eq!(f.status("bigfile"), FileState::Skipped);
    assert_eq!(f.status("merge"), FileState::Skipped);
    assert!(!f.root.join("bigfile").exists());
});

transcript!(size_limit_and_remote_deletion, "limitsize", None, Some(10), false, [
    "/source/osctest/limitsize?rev=latest" => "testUpdateLimitSizeAddDelete_filesremote",
    "/source/osctest/limitsize/exists?rev=2" => "testUpdateLimitSizeAddDelete_exists",
    "/source/osctest/limitsize/_meta" => META,
], "testUpdateLimitSizeAddDelete_files", "A    exists\nD    bigfile\nD    foo\nD    merge\nD    nochange\nAt revision 2.\n", |f: &Fixture| {
    for path in ["bigfile", "foo", "merge", ".osc/sources/nochange"] {
        assert!(!f.root.join(path).exists(), "{path}");
    }
    f.assert_file("nochange", &fixture("osctest/limitsize/nochange"));
});

transcript!(service_files_requested, "services", None, None, true, [
    "/source/osctest/services?rev=latest" => "testUpdateServiceFilesAddDelete_filesremote",
    "/source/osctest/services/bigfile?rev=1c5d541a029694c43d5341cabcb4f40f" => "testUpdateServiceFilesAddDelete_bigfile",
    "/source/osctest/services/_service:bar?rev=1c5d541a029694c43d5341cabcb4f40f" => "testUpdateServiceFilesAddDelete__service:bar",
    "/source/osctest/services/_service:foo?rev=1c5d541a029694c43d5341cabcb4f40f" => "testUpdateServiceFilesAddDelete__service:foo",
    "/source/osctest/services/_meta" => META,
], "testUpdateServiceFilesAddDelete_files", "A    bigfile\nD    _service:exists\nA    _service:bar\nA    _service:foo\nAt revision 2.\n", |f: &Fixture| {
    f.assert_file("_service:bar", b"another service\n");
    f.assert_file("_service:foo", b"small\n");
    assert!(f.root.join("_service:exists").exists());
});

transcript!(service_files_skipped, "services", None, None, false, [
    "/source/osctest/services?rev=latest" => "testUpdateServiceFilesAddDelete_filesremote",
    "/source/osctest/services/bigfile?rev=2" => "testUpdateServiceFilesAddDelete_bigfile",
    "/source/osctest/services/_meta" => META,
], "testUpdateServiceFilesAddDelete_files", "A    bigfile\nD    _service:exists\nAt revision 2.\n", |f: &Fixture| {
    assert!(!f.root.join("_service:bar").exists());
    assert!(!f.root.join("_service:foo").exists());
    assert!(f.root.join("_service:exists").exists());
});

const RAW_SOURCE: &str = "0123456789abcdef0123456789abcdef";
const SERVICE_MARK: &str = "fedcba9876543210fedcba9876543210";
const PRODUCT: &str = "_service:extract_file:payload";
const PRODUCT_BYTES: &[u8] = b"generated payload\n";

fn service_listing(rev: u64, digest: &str, info: &str, sources: &[(&str, &[u8])]) -> String {
    listing(rev, sources).replacen(
        &format!("<directory rev=\"{rev}\">"),
        &format!("<directory rev=\"{rev}\" srcmd5=\"{digest}\">{info}"),
        1,
    )
}

#[tokio::test]
async fn service_update_pins_the_selected_result_and_reuses_unchanged_outputs() {
    let f = Fixture::with_sources(&[("source", b"old")]);
    let current = [("source", b"new".as_slice())];
    let raw = service_listing(
        2,
        RAW_SOURCE,
        &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#),
        &current,
    );
    let expanded = service_listing(
        2,
        SERVICE_MARK,
        &format!(r#"<serviceinfo code="succeeded" lsrcmd5="{RAW_SOURCE}"/>"#),
        &[current[0], (PRODUCT, PRODUCT_BYTES)],
    );
    for initial in [true, false] {
        let mut steps = vec![
            ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, &raw),
            ScriptedStep::new(
                "GET",
                "/source/osctest/replay?rev=2&expand=1",
                200,
                &expanded,
            ),
        ];
        if initial {
            steps.extend([
                ScriptedStep::new(
                    "GET",
                    &format!("/source/osctest/replay/source?rev={SERVICE_MARK}"),
                    200,
                    b"new",
                ),
                ScriptedStep::new(
                    "GET",
                    &format!("/source/osctest/replay/{PRODUCT}?rev={SERVICE_MARK}"),
                    200,
                    PRODUCT_BYTES,
                ),
            ]);
        }
        steps.push(get("/source/osctest/replay/_meta", META));
        let (result, output) = f.update(steps, Some("2"), None, true).await;
        result.expect("update to successful service result");
        if initial {
            assert_eq!(
                output,
                format!("U    source\nA    {PRODUCT}\nAt revision 2.\n")
            );
        } else {
            assert_eq!(output, "At revision 2.\n");
        }
        f.assert_file("source", b"new");
        f.assert_file(PRODUCT, PRODUCT_BYTES);
        assert_eq!(f.status(PRODUCT), FileState::Skipped);
        assert!(!f.root.join(".osc/sources").join(PRODUCT).exists());
    }
}

#[tokio::test]
async fn service_update_rejects_a_different_result_or_unverifiable_output_before_download() {
    let raw = service_listing(
        2,
        RAW_SOURCE,
        &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#),
        &[],
    );
    let success = format!(r#"<serviceinfo code="succeeded" lsrcmd5="{RAW_SOURCE}"/>"#);
    for (expanded, error) in [
        (
            service_listing(2, RAW_SOURCE, &success, &[(PRODUCT, PRODUCT_BYTES)]),
            "did not match successful service result",
        ),
        (
            service_listing(
                2,
                SERVICE_MARK,
                &format!(r#"<serviceinfo code="succeeded" lsrcmd5="{SERVICE_MARK}"/>"#),
                &[(PRODUCT, PRODUCT_BYTES)],
            ),
            "did not originate from",
        ),
        (
            service_listing(
                2,
                SERVICE_MARK,
                &format!(r#"{success}<entry name="{PRODUCT}" size="5" mtime="1282054323"/>"#),
                &[],
            ),
            "incomplete files meta",
        ),
    ] {
        let f = Fixture::with_sources(&[]);
        let (result, _) = f
            .update(
                vec![
                    ScriptedStep::new("GET", "/source/osctest/replay?rev=latest", 200, &raw),
                    ScriptedStep::new(
                        "GET",
                        "/source/osctest/replay?rev=2&expand=1",
                        200,
                        expanded,
                    ),
                ],
                None,
                None,
                true,
            )
            .await;
        let actual = result
            .expect_err("reject an untrusted expansion")
            .to_string();
        assert!(actual.contains(error), "{actual}");
        assert!(!f.root.join(".osc/_in_update").exists());
        assert!(!f.root.join(PRODUCT).exists());
    }
}

#[tokio::test]
async fn service_update_does_not_resolve_or_download_a_non_successful_mark() {
    for code in [
        r#"code="failed""#,
        r#"code="running""#,
        r#"code="queued""#,
        "",
        r#"code="succeeded" error="not a usable result""#,
    ] {
        let f = Fixture::with_sources(&[("source", b"old")]);
        let raw = service_listing(
            2,
            RAW_SOURCE,
            &format!(r#"<serviceinfo {code} xsrcmd5="{SERVICE_MARK}"/>"#),
            &[("source", b"new"), (PRODUCT, PRODUCT_BYTES)],
        );
        let (result, _) = f
            .update(
                vec![
                    ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, raw),
                    ScriptedStep::new(
                        "GET",
                        &format!("/source/osctest/replay/source?rev={RAW_SOURCE}"),
                        200,
                        b"new",
                    ),
                    get("/source/osctest/replay/_meta", META),
                ],
                Some("2"),
                None,
                true,
            )
            .await;
        result.expect("ordinary source update despite unavailable service");
        f.assert_file("source", b"new");
        assert!(!f.root.join(PRODUCT).exists(), "{code}");
    }
}

#[tokio::test]
async fn interrupted_service_update_replays_its_pinned_result_without_the_flag() {
    let f = Fixture::with_sources(&[]);
    let raw = service_listing(
        2,
        RAW_SOURCE,
        &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#),
        &[],
    );
    let expanded = service_listing(
        2,
        SERVICE_MARK,
        &format!(r#"<serviceinfo code="succeeded" lsrcmd5="{RAW_SOURCE}"/>"#),
        &[(PRODUCT, PRODUCT_BYTES)],
    );
    let product = format!("/source/osctest/replay/{PRODUCT}?rev={SERVICE_MARK}");
    let (result, _) = f
        .update(
            vec![
                ScriptedStep::new("GET", "/source/osctest/replay?rev=latest", 200, &raw),
                ScriptedStep::new(
                    "GET",
                    "/source/osctest/replay?rev=2&expand=1",
                    200,
                    &expanded,
                ),
                ScriptedStep::new("GET", &product, 200, b"wrong checksum"),
            ],
            None,
            None,
            true,
        )
        .await;
    assert!(
        result
            .expect_err("reject corrupt output")
            .to_string()
            .contains("MD5 mismatch")
    );
    assert!(!f.root.join(PRODUCT).exists());
    let (result, output) = f
        .update(
            vec![
                ScriptedStep::new("GET", &product, 200, PRODUCT_BYTES),
                get("/source/osctest/replay/_meta", META),
                ScriptedStep::new("GET", "/source/osctest/replay?rev=latest", 200, &raw),
                get("/source/osctest/replay/_meta", META),
            ],
            None,
            None,
            false,
        )
        .await;
    result.expect("resume and then update ordinary sources");
    assert!(output.starts_with(&format!("resuming broken update...\nA    {PRODUCT}\n")));
    f.assert_file(PRODUCT, PRODUCT_BYTES);
    assert!(!f.root.join(".osc/_in_update").exists());
    assert!(!f.root.join(".osc/sources").join(PRODUCT).exists());
}

#[tokio::test]
async fn service_update_does_not_fall_back_to_an_old_linked_result() {
    let f = Fixture::with_sources(&[]);
    let wc = PackageWc::open(&f.root).expect("working copy");
    wc.store
        .set_files_raw(
            service_listing(
                1,
                SERVICE_MARK,
                &format!(r#"<linkinfo srcmd5="{SERVICE_MARK}" lsrcmd5="{RAW_SOURCE}"/>"#),
                &[],
            )
            .as_bytes(),
        )
        .expect("expanded link checkout");
    let raw = service_listing(
        2,
        RAW_SOURCE,
        r#"<linkinfo error="service in progress"/>"#,
        &[("_link", b"linked")],
    );
    let (result, _) = f
        .update(
            vec![ScriptedStep::new(
                "GET",
                "/source/osctest/replay?rev=latest",
                200,
                raw,
            )],
            None,
            None,
            true,
        )
        .await;
    assert!(
        result
            .expect_err("target service is still running")
            .to_string()
            .contains("service in progress")
    );
    assert!(!f.root.join(PRODUCT).exists());
}

#[tokio::test]
async fn service_update_keeps_the_local_base_for_frozen_and_pulled_links() {
    const BASE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for marker in ["_frozenlink", "_pulled"] {
        let f = Fixture::with_sources(&[("inherited", b"from base A")]);
        let wc = PackageWc::open(&f.root).expect("linked working copy");
        let local_link = format!(r#"<linkinfo srcmd5="{BASE}" lsrcmd5="{RAW_SOURCE}"/>"#);
        wc.store
            .set_files_raw(
                service_listing(
                    1,
                    SERVICE_MARK,
                    &local_link,
                    &[("inherited", b"from base A")],
                )
                .as_bytes(),
            )
            .expect("expanded working-copy manifest");
        if marker == "_frozenlink" {
            wc.store
                .mark_frozen_link()
                .expect("freeze the link at base A");
        } else {
            wc.store
                .write_string(marker, Some(BASE))
                .expect("record the pull base");
        }
        let moving_target = service_listing(
            2,
            RAW_SOURCE,
            r#"<linkinfo srcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" xsrcmd5="cccccccccccccccccccccccccccccccc"/>"#,
            &[("_link", b"floating link")],
        );
        let selected = service_listing(
            2,
            RAW_SOURCE,
            &format!(r#"<linkinfo srcmd5="{BASE}" xsrcmd5="{SERVICE_MARK}"/>"#),
            &[("_link", b"floating link")],
        );
        let expanded = service_listing(
            2,
            SERVICE_MARK,
            &local_link,
            &[("inherited", b"from base A"), (PRODUCT, PRODUCT_BYTES)],
        );
        let server = ScriptedServer::start([
            ScriptedStep::new(
                "GET",
                "/source/osctest/replay?rev=latest",
                200,
                moving_target,
            ),
            ScriptedStep::new(
                "GET",
                &format!("/source/osctest/replay?rev=latest&linkrev={BASE}"),
                200,
                selected,
            ),
            ScriptedStep::new(
                "GET",
                &format!("/source/osctest/replay?rev=2&linkrev={BASE}&expand=1"),
                200,
                expanded,
            ),
            ScriptedStep::new(
                "GET",
                &format!("/source/osctest/replay/{PRODUCT}?rev={SERVICE_MARK}"),
                200,
                PRODUCT_BYTES,
            ),
            get("/source/osctest/replay/_meta", META),
        ])
        .await;
        let (client, url) = client(&server, &f.temp);
        let remote = Remote::new(&client, &url).expect("remote");
        // Observe that the floating target is now B before exercising `up -S`.
        let head = remote
            .files_meta_raw("osctest", "replay", Default::default())
            .await
            .expect("floating target listing")
            .bytes()
            .await
            .expect("floating target XML");
        assert!(String::from_utf8_lossy(&head).contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        update::update_package(
            &remote,
            &wc,
            Path::new(""),
            &UpdateOptions {
                service_files: true,
                ..UpdateOptions::default()
            },
            &GeneralOptions::default(),
            |_| {},
        )
        .await
        .expect("update links against base A");
        server
            .verify()
            .expect("both service listings must pin base A");
        f.assert_file("inherited", b"from base A");
        f.assert_file(PRODUCT, PRODUCT_BYTES);
        assert!(wc.store.exists(marker).expect("read link marker"));
        assert!(!f.root.join("_link").exists());
    }
}

#[tokio::test]
async fn blocked_own_service_never_unexpands_an_existing_working_copy() {
    for (state, info, reason) in [
        ("running", "", "running"),
        (
            "failed",
            "<error>checksum mismatch</error>",
            "checksum mismatch",
        ),
    ] {
        let f = Fixture::with_sources(&[("inherited", b"expanded content")]);
        let wc = PackageWc::open(&f.root).expect("working copy");
        let original = service_listing(
            1,
            SERVICE_MARK,
            &format!(r#"<linkinfo srcmd5="{SERVICE_MARK}" lsrcmd5="{RAW_SOURCE}"/>"#),
            &[("inherited", b"expanded content")],
        );
        wc.store
            .set_files_raw(original.as_bytes())
            .expect("expanded working-copy manifest");
        fs::write(f.root.join(PRODUCT), PRODUCT_BYTES).expect("previous generated file");
        let raw = service_listing(
            2,
            RAW_SOURCE,
            &format!(r#"<serviceinfo code="{state}">{info}</serviceinfo>"#),
            &[("_link", b"unexpanded")],
        );
        let (result, output) = f
            .update(
                vec![ScriptedStep::new(
                    "GET",
                    "/source/osctest/replay?rev=latest",
                    200,
                    raw,
                )],
                None,
                None,
                true,
            )
            .await;
        let error = result
            .expect_err("expanded service tree is not available")
            .to_string();
        assert!(
            error.contains("LinkExpandError") && error.contains(reason),
            "{error}"
        );
        assert!(output.is_empty(), "{state}: {output}");
        f.assert_file("inherited", b"expanded content");
        f.assert_file(PRODUCT, PRODUCT_BYTES);
        f.assert_file(".osc/_files", original.as_bytes());
        assert!(!f.root.join("_link").exists());
        assert!(!f.root.join(".osc/_in_update").exists());
        assert!(!f.root.join(".osc/_in_update_services").exists());
    }
}

transcript!(metadata_mode, "metamode", None, None, false, [
    "/source/osctest/metamode?meta=1&rev=latest" => "testUpdateMetaMode_filesremote",
    "/source/osctest/metamode/_meta?meta=1&rev=1" => "testUpdateMetaMode__meta",
], "testUpdateMetaMode_filesremote", "A    _meta\nD    foo\nD    merge\nD    nochange\nAt revision 1.\n", |f: &Fixture| {
    assert_eq!(f.status("_meta"), FileState::Unchanged);
    assert!(!f.root.join("merge").exists());
});

transcript!(empty_package, "new", None, None, false, [
    "/source/osctest/new?rev=latest" => "testUpdateNew_filesremote",
    "/source/osctest/new/_meta" => META,
], "testUpdateNew_filesremote", "At revision None.\n");

transcript!(resume_pending_update, "resume", Some("2"), None, false, [
    "/source/osctest/simple/foo?rev=2" => "testUpdateResume_foo",
    "/source/osctest/simple/merge?rev=2" => "testUpdateResume_merge",
    "/source/osctest/simple/_meta" => META,
    "/source/osctest/simple?rev=2" => "testUpdateResume_files",
    "/source/osctest/simple/_meta" => META,
], "testUpdateResume_files", "resuming broken update...\nU    foo\nU    merge\nAt revision 2.\nAt revision 2.\n");

transcript!(resume_after_remote_deletion, "resume_deleted", Some("1"), None, false, [
    "/source/osctest/simple/foo?rev=1" => "testUpdateResumeDeletedFile_foo",
    "/source/osctest/simple/merge?rev=1" => "testUpdateResumeDeletedFile_merge",
    "/source/osctest/simple/_meta" => META,
    "/source/osctest/simple?rev=1" => "testUpdateResumeDeletedFile_files",
    "/source/osctest/simple/_meta" => META,
], "testUpdateResumeDeletedFile_files", "resuming broken update...\nD    added\nU    foo\nU    merge\nAt revision 1.\nAt revision 1.\n", |f: &Fixture| {
    assert!(!f.root.join("added").exists());
    assert!(!f.root.join(".osc/sources/added").exists());
});

fn mark_merge(f: &Fixture, manifest: impl AsRef<[u8]>, name: &str) {
    fs::write(
        f.root.join(".osc/_in_update_merge"),
        [&Md5::digest(manifest.as_ref())[..], name.as_bytes()].concat(),
    )
    .expect("record merge completion");
}

enum MergeReplay {
    Backup,
    Committed,
    EditedSidecar,
    MissingSidecar,
}

async fn resume_clean_merge(replay: MergeReplay) {
    const BASE: &[u8] = b"top\none\ntwo\nthree\nbottom\n";
    const MINE: &[u8] = b"local\none\ntwo\nthree\nbottom\n";
    const THEIRS: &[u8] = b"top\none\ntwo\nthree\nupstream\n";
    const MERGED: &[u8] = b"local\none\ntwo\nthree\nupstream\n";
    let f = Fixture::with_sources(&[("script", BASE)]);
    let target = listing(2, &[("script", THEIRS)]);
    let journal = f.pending(&target);
    fs::write(f.root.join("script"), MERGED).expect("interrupted working result");
    fs::write(f.root.join("script.mine"), MINE).expect("mine");
    match replay {
        MergeReplay::Backup | MergeReplay::Committed => {
            fs::write(f.root.join("script.new"), THEIRS).expect("theirs");
        }
        MergeReplay::EditedSidecar => {
            fs::write(f.root.join("script.new"), b"edited after merge\n").expect("edited theirs");
        }
        MergeReplay::MissingSidecar => {}
    }
    mark_merge(&f, &target, "script");
    let mut steps = Vec::new();
    let active = matches!(replay, MergeReplay::Backup);
    if active {
        fs::write(journal.join("script"), MINE).expect("original contents");
        #[cfg(unix)]
        f.set_mode(".osc/_in_update/script", 0o751);
    } else {
        #[cfg(unix)]
        f.set_mode("script", 0o751);
        // Preserve a post-crash edit too: committed recovery should not run diff3.
        fs::write(
            f.root.join("script"),
            b"local\none\ntwo\nthree\npost-crash\n",
        )
        .expect("edit after merge commit");
    }
    if !matches!(replay, MergeReplay::Committed) {
        steps.push(ScriptedStep::new(
            "GET",
            "/source/osctest/replay/script?rev=2",
            200,
            THEIRS,
        ));
    }
    steps.extend([
        get("/source/osctest/replay/_meta", META),
        ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, target),
        get("/source/osctest/replay/_meta", META),
    ]);
    let (result, output) = f.update(steps, Some("2"), None, false).await;
    result.expect("resume merge");
    assert!(
        output.starts_with("resuming broken update...\n"),
        "{output}"
    );
    assert_eq!(output.contains("warning:"), active, "{output}");
    assert!(
        output.ends_with("G    script\nAt revision 2.\nAt revision 2.\n"),
        "{output}"
    );
    f.assert_file(
        "script",
        if active {
            MERGED
        } else {
            b"local\none\ntwo\nthree\npost-crash\n"
        },
    );
    f.assert_file(".osc/sources/script", THEIRS);
    assert_eq!(f.status("script"), FileState::Modified);
    for path in [
        "script.mine",
        "script.new",
        ".osc/_in_update",
        ".osc/_in_update_merge",
    ] {
        assert!(!f.root.join(path).exists(), "{path}");
    }
    #[cfg(unix)]
    f.assert_mode("script", 0o751);
}

#[tokio::test]
async fn resume_merge_replays_against_old_pristine_with_backup() {
    resume_clean_merge(MergeReplay::Backup).await;
}

#[tokio::test]
async fn resume_committed_clean_merge_updates_old_pristine_without_remerging() {
    resume_clean_merge(MergeReplay::Committed).await;
}

#[tokio::test]
async fn resume_committed_merge_refetches_when_the_new_sidecar_was_edited_or_removed() {
    resume_clean_merge(MergeReplay::EditedSidecar).await;
    resume_clean_merge(MergeReplay::MissingSidecar).await;
}

#[tokio::test]
async fn resume_before_merge_leaves_unrelated_working_files_untouched() {
    const BASE: &[u8] = b"local base\n";
    const THEIRS: &[u8] = b"upstream update\n";
    let f = Fixture::with_sources(&[("script", BASE)]);
    let target = listing(2, &[("script", THEIRS)]);
    f.pending(&target);
    fs::write(f.root.join("script.mine"), b"user's file\n").expect("sibling file");
    fs::write(f.root.join("script.new"), THEIRS).expect("other sibling file");
    let (result, output) = f
        .update(
            vec![
                ScriptedStep::new("GET", "/source/osctest/replay/script?rev=2", 200, THEIRS),
                get("/source/osctest/replay/_meta", META),
                ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, target),
                get("/source/osctest/replay/_meta", META),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    result.expect("resume before touching the working file");
    assert!(output.contains("U    script\n"), "{output}");
    f.assert_file("script", THEIRS);
    f.assert_file(".osc/sources/script", THEIRS);
    f.assert_file("script.mine", b"user's file\n");
    f.assert_file("script.new", THEIRS);
}

async fn resume_conflict(active: bool) {
    let f = Fixture::new("conflict");
    let target = fixture("testUpdateConflict_files");
    let journal = f.pending(&target);
    mark_merge(&f, &target, "merge");
    let mine = fixture("osctest/conflict/merge");
    let theirs = fixture("testUpdateConflict_merge");
    let committed = b"<<<<<<< ./merge.mine\nlocal\n=======\nremote\n>>>>>>> ./merge.new\n";
    fs::write(f.root.join("merge"), committed).expect("interrupted conflict result");
    fs::write(f.root.join("merge.mine"), &mine).expect("mine");
    fs::write(f.root.join("merge.new"), &theirs).expect("theirs");
    fs::write(
        f.root.join(".osc/_in_conflict"),
        if active {
            b"merge\nmerge\n".as_slice()
        } else {
            b"merge\n"
        },
    )
    .expect("conflict list");
    let mut steps = Vec::new();
    if active {
        fs::write(journal.join("merge"), &mine).expect("merge backup");
        steps.push(get(
            "/source/osctest/conflict/merge?rev=2",
            "testUpdateConflict_merge",
        ));
    }
    steps.extend([
        get("/source/osctest/conflict/_meta", META),
        get("/source/osctest/conflict?rev=2", "testUpdateConflict_files"),
        get(
            "/source/osctest/conflict/merge?rev=2",
            "testUpdateConflict_merge",
        ),
        get("/source/osctest/conflict/_meta", META),
    ]);
    let (result, output) = f.update(steps, Some("2"), None, false).await;
    result.expect("resume conflict");
    assert!(output.contains("C    merge\n"), "{output}");
    assert_eq!(output.contains("warning:"), active, "{output}");
    f.assert_file(".osc/_in_conflict", b"merge\n");
    f.assert_file("merge.mine", &mine);
    f.assert_file("merge.new", &theirs);
    if active {
        let merged = fs::read_to_string(f.root.join("merge")).expect("replayed diff3 result");
        assert!(merged.contains("<<<<<<< ./merge.mine"), "{merged}");
        assert!(merged.contains(">>>>>>> ./merge.new"), "{merged}");
        assert_ne!(merged.as_bytes(), committed);
    } else {
        f.assert_file("merge", committed);
    }
    assert_eq!(f.status("merge"), FileState::Conflict);
    f.list_equals("testUpdateConflict_files");
}

#[tokio::test]
async fn resume_conflict_with_active_backup_replays_and_deduplicates() {
    resume_conflict(true).await;
}

#[tokio::test]
async fn resume_committed_conflict_updates_old_pristine_without_remerging() {
    resume_conflict(false).await;
}

#[tokio::test]
async fn resume_recognizes_source_backups_before_legacy_copy_suffix() {
    let sources: &[(&str, &[u8])] = &[
        ("foo", b"stem\n"),
        ("foo.copy", b"pristine\n"),
        ("_files", b"tracked\n"),
    ];
    for (name, backup) in [("foo.copy", "foo.copy"), ("_files", ".files-update.copy")] {
        let f = Fixture::with_sources(sources);
        let target = listing(2, sources);
        let journal = f.pending(&target);
        fs::remove_file(f.root.join(name)).expect("interrupted working file removed");
        fs::write(journal.join(backup), b"local edits\n").expect("source backup");
        let (result, _) = f
            .update(
                vec![
                    get("/source/osctest/replay/_meta", META),
                    ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, target),
                    get("/source/osctest/replay/_meta", META),
                ],
                Some("2"),
                None,
                false,
            )
            .await;
        result.expect("resume backed up source");
        f.assert_file(name, b"local edits\n");
        assert_eq!(f.status(name), FileState::Modified);
        assert!(!journal.exists());
    }
}

#[tokio::test]
async fn update_discards_interrupted_backup_temps_on_start_and_resume() {
    for resume in [false, true] {
        let f = Fixture::new("simple");
        PackageWc::open(&f.root).expect("migrate fixture before simulating Rust interruption");
        let mut steps = Vec::new();
        if resume {
            let journal = f.pending(fixture("testUpdateNoChanges_files"));
            fs::write(journal.join("foo.copy"), b"partial legacy backup")
                .expect("stale Python temp");
            steps.push(get("/source/osctest/simple/_meta", META));
        }
        let temp = f.root.join(".osc/.in_update-partial");
        fs::write(&temp, b"partial Rust backup").expect("stale Rust temp");
        steps.extend([
            get("/source/osctest/simple?rev=1", "testUpdateNoChanges_files"),
            get("/source/osctest/simple/_meta", META),
        ]);
        let (result, _) = f.update(steps, Some("1"), None, false).await;
        result.expect("ignore partial backups");
        f.assert_file("foo", &fixture("osctest/simple/foo"));
        f.list_equals("testUpdateNoChanges_files");
        assert!(!temp.exists());
    }
}

#[tokio::test]
async fn resume_reports_unknown_journal_filename() {
    let f = Fixture::new("simple");
    let journal = f.pending(fixture("testUpdateNoChanges_files"));
    let unknown = journal.join("not-tracked.copy");
    fs::write(&unknown, b"unknown contents").expect("unexpected backup");
    let (result, _) = f.update(vec![], Some("1"), None, false).await;
    let error = result.expect_err("unknown journal entry").to_string();
    assert!(
        error.contains("'not-tracked.copy' is not known by meta"),
        "{error}"
    );
    assert_eq!(
        fs::read(unknown).expect("unknown entry"),
        b"unknown contents"
    );
}

#[tokio::test]
async fn md5_mismatch_leaves_both_working_copy_and_pristine_unmodified() {
    let f = Fixture::new("simple");
    let original = fs::read(f.root.join("foo")).expect("original");
    #[cfg(unix)]
    f.set_mode("foo", 0o750);
    let (result, output) = f
        .update(
            vec![
                get(
                    "/source/osctest/simple?rev=2",
                    "testUpdateUpstreamModifiedFile_files",
                ),
                ScriptedStep::new("GET", "/source/osctest/simple/foo?rev=2", 200, b"corrupted"),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    assert!(
        result
            .expect_err("checksum mismatch")
            .to_string()
            .contains("MD5 mismatch")
    );
    assert!(output.is_empty());
    f.assert_file("foo", &original);
    f.assert_file(".osc/sources/foo", &original);
    f.assert_file(".osc/_in_update/foo", &original);
    #[cfg(unix)]
    f.assert_mode(".osc/_in_update/foo", 0o750);
    assert!(
        !fs::read_dir(f.root.join(".osc/sources"))
            .expect("sources")
            .any(|entry| entry
                .expect("source")
                .file_name()
                .to_string_lossy()
                .ends_with("osctmp"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn updated_working_symlink_is_replaced_without_writing_through_it() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("simple");
    let target = f.temp.path().join("external");
    let working = f.root.join("foo");
    fs::rename(&working, &target).expect("move initial content outside the checkout");
    f.set_mode(&target, 0o750);
    let original = fs::read(&target).expect("original");
    symlink(&target, &working).expect("create working symlink");
    let (result, output) = f
        .update(
            vec![
                get(
                    "/source/osctest/simple?rev=2",
                    "testUpdateUpstreamModifiedFile_files",
                ),
                get(
                    "/source/osctest/simple/foo?rev=2",
                    "testUpdateUpstreamModifiedFile_foo",
                ),
                get("/source/osctest/simple/_meta", META),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    result.expect("replace working symlink");
    assert_eq!(output, "U    foo\nAt revision 2.\n");
    assert!(!working.is_symlink());
    assert_eq!(fs::read(&target).expect("external file"), original);
    f.assert_mode(&target, 0o750);
    f.assert_file("foo", &fixture("testUpdateUpstreamModifiedFile_foo"));
    f.assert_mode("foo", 0o644);
}

#[cfg(unix)]
#[tokio::test]
async fn upstream_update_preserves_regular_mode_without_special_bits() {
    let f = Fixture::new("simple");
    f.set_mode("foo", 0o6751);
    let (result, output) = f
        .update(
            vec![
                get(
                    "/source/osctest/simple?rev=2",
                    "testUpdateUpstreamModifiedFile_files",
                ),
                get(
                    "/source/osctest/simple/foo?rev=2",
                    "testUpdateUpstreamModifiedFile_foo",
                ),
                get("/source/osctest/simple/_meta", META),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    result.expect("update executable");
    assert_eq!(output, "U    foo\nAt revision 2.\n");
    f.assert_file("foo", &fixture("testUpdateUpstreamModifiedFile_foo"));
    f.assert_mode("foo", 0o751);
}

#[cfg(unix)]
#[tokio::test]
async fn binary_merge_preserves_mine_mode_without_special_bits() {
    let f = Fixture::with_sources(&[("binary", b"old\0")]);
    let theirs = b"new\0";
    let target = listing(2, &[("binary", theirs)]);
    fs::write(f.root.join("binary"), b"mine\0").expect("local binary edits");
    f.set_mode("binary", 0o4751);
    let (result, output) = f
        .update(
            vec![
                ScriptedStep::new("GET", "/source/osctest/replay?rev=2", 200, target),
                ScriptedStep::new("GET", "/source/osctest/replay/binary?rev=2", 200, theirs),
                get("/source/osctest/replay/_meta", META),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    result.expect("binary conflict");
    assert_eq!(output, "C    binary\nAt revision 2.\n");
    f.assert_file("binary", theirs);
    f.assert_file("binary.mine", b"mine\0");
    f.assert_mode("binary", 0o751);
}

async fn refused_untracked_project_path(setup: impl FnOnce(&Path), check: impl FnOnce(&Path)) {
    let temp = tempfile::tempdir().expect("tempdir");
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/source/project",
            200,
            r#"<directory><entry name="existing"/></directory>"#,
        ),
        ScriptedStep::new(
            "GET",
            "/source/project?view=info&nofilename=1&package=existing",
            200,
            r#"<sourceinfolist><sourceinfo package="existing"/></sourceinfolist>"#,
        ),
    ])
    .await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("project");
    let mut general = GeneralOptions::default();
    general.do_package_tracking = false;
    general.exclude_glob = vec!["existing".into(), "*.keep".into()];
    let wc = checkout::init_project(&root, &url, "project", &general).expect("project init");
    let existing = root.join("existing");
    setup(&existing);
    let mtime = |path: &Path| {
        fs::symlink_metadata(path)
            .expect("preexisting path")
            .modified()
            .expect("modification time")
    };
    let before = mtime(&existing);
    let result = update::update_project(
        &remote,
        &url,
        &wc,
        &root,
        &UpdateOptions::default(),
        &general,
        |_| {},
    )
    .await;
    let error = result
        .expect_err("must not check out over existing path")
        .to_string();
    assert!(error.contains("PackageExists: project/existing"), "{error}");
    assert_eq!(mtime(&existing), before);
    assert!(!existing.join(".osc").exists());
    check(&existing);
    server.verify().expect("no package checkout requests");
}

#[tokio::test]
async fn non_tracking_project_update_leaves_existing_directory_untouched() {
    refused_untracked_project_path(
        |existing| {
            fs::create_dir(existing).expect("local directory");
            fs::write(existing.join("content.keep"), b"local content").expect("local file");
        },
        |existing| {
            assert_eq!(
                fs::read(existing.join("content.keep")).expect("local file"),
                b"local content"
            );
        },
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn non_tracking_project_update_refuses_dangling_symlink() {
    use std::os::unix::fs::symlink;

    refused_untracked_project_path(
        |existing| symlink("missing", existing).expect("dangling symlink"),
        |existing| {
            assert_eq!(
                fs::read_link(existing).expect("original symlink"),
                Path::new("missing")
            )
        },
    )
    .await;
}

#[tokio::test]
async fn project_update_skips_local_links_and_tracks_new_packages() {
    let temp = tempfile::tempdir().expect("tempdir");
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project", 200, r#"<directory><entry name="new"/><entry name="alias"/></directory>"#),
        ScriptedStep::new("GET", "/source/project?view=info&nofilename=1&package=new&package=alias", 200,
            r#"<sourceinfolist><sourceinfo package="new"/><sourceinfo package="alias"><linked project="project" package="new"/></sourceinfo></sourceinfolist>"#),
        ScriptedStep::new("GET", "/source/project/new/_meta", 200, "<package />"),
        ScriptedStep::new("GET", "/source/project/new?rev=latest", 200, "<directory rev=\"1\" />"),
        ScriptedStep::new("GET", "/source/project/new?rev=latest", 200, "<directory rev=\"1\" />"),
        ScriptedStep::new("GET", "/source/project/new/_meta", 200, "<package />"),
    ]).await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("project");
    let general = GeneralOptions::default();
    let wc = checkout::init_project(&root, &url, "project", &general).expect("init project");
    let mut output = String::new();
    update::update_project(
        &remote,
        &url,
        &wc,
        &root,
        &UpdateOptions::default(),
        &general,
        |line| output.push_str(line),
    )
    .await
    .expect("project update");
    assert_eq!(
        output,
        format!(
            "checking out new package new\nA    {}/new\nAt revision 1.\nSkipping alias (link to package new)\n",
            root.display()
        )
    );
    let packages = wc.tracked_packages().expect("tracker").packages;
    assert_eq!(packages[0].name, "new");
    assert!(!root.join("alias").exists());
    server.verify().expect("project transcript");
}

#[tokio::test]
async fn project_update_fetches_service_results_before_running_local_services_for_a_new_package() {
    let temp = tempfile::tempdir().expect("tempdir");
    let raw = service_listing(
        2,
        RAW_SOURCE,
        &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#),
        &[],
    );
    let expanded = service_listing(
        2,
        SERVICE_MARK,
        &format!(r#"<serviceinfo code="succeeded" lsrcmd5="{RAW_SOURCE}"/>"#),
        &[(PRODUCT, PRODUCT_BYTES)],
    );
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/source/project",
            200,
            r#"<directory><entry name="new"/></directory>"#,
        ),
        ScriptedStep::new(
            "GET",
            "/source/project?view=info&nofilename=1&package=new",
            200,
            r#"<sourceinfolist><sourceinfo package="new"/></sourceinfolist>"#,
        ),
        ScriptedStep::new("GET", "/source/project/new/_meta", 200, "<package />"),
        ScriptedStep::new("GET", "/source/project/new?rev=latest", 200, raw),
        ScriptedStep::new("GET", "/source/project/new?rev=2&expand=1", 200, expanded),
        ScriptedStep::new(
            "GET",
            &format!("/source/project/new/{PRODUCT}?rev={SERVICE_MARK}"),
            200,
            PRODUCT_BYTES,
        ),
        ScriptedStep::new("GET", "/source/project/new/_meta", 200, "<package />"),
        ScriptedStep::new(
            "POST",
            "/source/project/new?cmd=getprojectservices",
            200,
            "<services />",
        ),
    ])
    .await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("project");
    let general = GeneralOptions::default();
    let wc = checkout::init_project(&root, &url, "project", &general).expect("init project");
    let mut output = String::new();
    update::update_project(
        &remote,
        &url,
        &wc,
        &root,
        &UpdateOptions {
            service_files: true,
            run_local_services: true,
            ..UpdateOptions::default()
        },
        &general,
        |line| output.push_str(line),
    )
    .await
    .expect("project update with services");
    server
        .verify()
        .expect("remote expansion before local service resolution");
    let package = root.join("new");
    assert_eq!(
        fs::read(package.join(PRODUCT)).expect("service result"),
        PRODUCT_BYTES
    );
    assert!(!package.join(".osc/sources").join(PRODUCT).exists());
    assert!(
        output.ends_with("At revision 2.\nRunning all source services local\n"),
        "{output}"
    );
    assert_eq!(
        wc.tracked_packages().expect("tracker").packages[0].name,
        "new"
    );
}

#[tokio::test]
async fn canceled_update_can_be_resumed_with_local_edits_saved() {
    let f = Fixture::new("resume");
    fs::write(f.root.join("foo"), b"local edits after interruption\n").expect("local edits");
    let (result, output) = f
        .update(
            vec![
                get("/source/osctest/simple/foo?rev=2", "testUpdateResume_foo"),
                get(
                    "/source/osctest/simple/merge?rev=2",
                    "testUpdateResume_merge",
                ),
                get("/source/osctest/simple/_meta", META),
                get("/source/osctest/simple?rev=2", "testUpdateResume_files"),
                get("/source/osctest/simple/_meta", META),
            ],
            Some("2"),
            None,
            false,
        )
        .await;
    result.expect("resume with local edits");
    assert!(
        output
            .contains("after the broken update. Restored original file and saved modified version")
    );
    let saved = fs::read_dir(&f.root)
        .expect("list saved files")
        .find_map(|entry| {
            let entry = entry.expect("entry");
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("foo.")
                .then(|| entry.path())
        })
        .expect("saved file");
    assert_eq!(
        fs::read(saved).expect("preserved edit"),
        b"local edits after interruption\n"
    );
    f.assert_file("foo", &fixture("testUpdateResume_foo"));
    f.list_equals("testUpdateResume_files");
}

#[test]
fn init_files_match_upstream() {
    let temp = tempfile::tempdir().expect("tempdir");
    let url = Url::parse("http://localhost").expect("API URL");
    let prj = checkout::init_project(
        &temp.path().join("testprj"),
        &url,
        "testprj",
        &GeneralOptions::default(),
    )
    .expect("project init");
    assert_eq!(
        prj.store
            .read_file("_packages")
            .expect("read tracker")
            .expect("tracker"),
        b"<project name=\"testprj\" />"
    );
    let wc = checkout::init_package(
        &prj.store.root().join("testpkg"),
        &url,
        "testprj",
        "testpkg",
        &CheckoutOptions {
            meta: true,
            size_limit: Some(42),
            ..CheckoutOptions::default()
        },
    )
    .expect("package init");
    for (name, bytes) in [
        ("_apiurl", b"http://localhost\n".as_slice()),
        ("_project", b"testprj\n"),
        ("_package", b"testpkg\n"),
        ("_meta_mode", b"\n"),
        ("_size_limit", b"42\n"),
        ("_files", b"<directory />\n"),
    ] {
        assert_eq!(
            wc.store
                .read_file(name)
                .expect("read metadata")
                .expect("metadata"),
            bytes
        );
    }
}

#[test]
fn initialization_does_not_replace_existing_state() {
    let temp = tempfile::tempdir().expect("tempdir");
    let url = Url::parse("http://localhost").expect("API URL");
    let root = temp.path().join("testprj");
    let mut general = GeneralOptions::default();
    general.do_package_tracking = false;
    let prj = checkout::init_project(&root, &url, "testprj", &general).expect("untracked project");
    assert!(!prj.store.exists("_packages").expect("tracker presence"));
    assert!(checkout::init_project(&root, &url, "second", &general).is_err());
    assert_eq!(
        prj.store.project().expect("project marker").as_deref(),
        Some("testprj")
    );
    let file = root.join("notdir");
    fs::write(&file, b"contents").expect("existing file");
    assert!(
        checkout::init_package(
            &file,
            &url,
            "testprj",
            "notdir",
            &CheckoutOptions::default()
        )
        .is_err()
    );
    assert_eq!(
        fs::read(file).expect("existing file remains unchanged"),
        b"contents"
    );
}

#[tokio::test]
async fn checkout_a_broken_link_at_its_last_working_revision() {
    const EXPANDED: &str = "0123456789abcdef0123456789abcdef";
    let temp = tempfile::tempdir().expect("tempdir");
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project/pkg/_meta", 200, "<package />"),
        ScriptedStep::new("GET", "/source/project/pkg?rev=latest", 200,
            r#"<directory><linkinfo error="cannot apply patch"/></directory>"#),
        ScriptedStep::new("GET", "/source/project/pkg?rev=latest&linkrev=base", 200,
            format!(r#"<directory><linkinfo xsrcmd5="{EXPANDED}"/></directory>"#)),
        ScriptedStep::new("GET", &format!("/source/project/pkg?rev={EXPANDED}"), 200,
            format!(r#"<directory rev="5" srcmd5="{EXPANDED}"><entry name="source" md5="5d41402abc4b2a76b9719d911017c592" size="5" mtime="1200000000"/></directory>"#)),
        ScriptedStep::new("GET", "/source/project/pkg/source?rev=5", 200, "hello"),
        ScriptedStep::new("GET", "/source/project/pkg/_meta", 200, "<package />"),
    ]).await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("pkg");
    let mut output = String::new();
    checkout::checkout_package(
        &remote,
        &url,
        "project",
        "pkg",
        checkout::Destination::Standalone(&root),
        &CheckoutOptions::default(),
        &GeneralOptions::default(),
        |line| output.push_str(line),
    )
    .await
    .expect("checkout fallback");
    server.verify().expect("frozen link request transcript");
    let wc = PackageWc::open(&root).expect("checkout");
    assert!(wc.store.frozen_link().expect("frozen marker"));
    assert_eq!(
        fs::read(root.join("source")).expect("working file"),
        b"hello"
    );
    assert!(output.contains("currently broken. Checking\nout the last working version"));
    assert!(output.ends_with("At revision 5.\n"));
}

#[tokio::test]
async fn file_checkout_pins_inherited_service_output_to_the_expanded_link() {
    let temp = tempfile::tempdir().expect("tempdir");
    let raw = service_listing(
        1,
        RAW_SOURCE,
        &format!(r#"<linkinfo lsrcmd5="{RAW_SOURCE}" xsrcmd5="{SERVICE_MARK}"/>"#),
        &[("_link", b"linked")],
    );
    let expanded = service_listing(
        1,
        SERVICE_MARK,
        &format!(r#"<linkinfo lsrcmd5="{RAW_SOURCE}"/>"#),
        &[(PRODUCT, PRODUCT_BYTES)],
    );
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project/alias?rev=1", 200, raw),
        ScriptedStep::new("GET", "/source/project/alias?rev=1&expand=1", 200, expanded),
        ScriptedStep::new(
            "GET",
            &format!("/source/project/alias/{PRODUCT}?rev={SERVICE_MARK}"),
            200,
            PRODUCT_BYTES,
        ),
    ])
    .await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    checkout::checkout_file(
        &remote,
        "project",
        "alias",
        PRODUCT,
        temp.path(),
        &CheckoutOptions {
            revision: Some("1".into()),
            service_files: true,
            run_local_services: true,
            ..CheckoutOptions::default()
        },
        &GeneralOptions::default(),
    )
    .await
    .expect("checkout only the inherited service file");
    server
        .verify()
        .expect("selected link, pinned expansion and download");
    assert_eq!(
        fs::read(temp.path().join(PRODUCT)).expect("file checkout"),
        PRODUCT_BYTES
    );
    assert!(!temp.path().join(".osc").exists());
}

#[tokio::test]
async fn file_checkout_can_read_own_service_result_without_expanding_link() {
    let temp = tempfile::tempdir().expect("tempdir");
    let raw = service_listing(
        1,
        RAW_SOURCE,
        &format!(
            r#"<linkinfo lsrcmd5="{RAW_SOURCE}" xsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/><serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#
        ),
        &[("_link", b"linked")],
    );
    let expanded = service_listing(
        1,
        SERVICE_MARK,
        &format!(r#"<serviceinfo lsrcmd5="{RAW_SOURCE}"/>"#),
        &[("_link", b"linked"), (PRODUCT, PRODUCT_BYTES)],
    );
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project/alias?rev=1", 200, raw),
        ScriptedStep::new(
            "GET",
            &format!("/source/project/alias?rev={SERVICE_MARK}"),
            200,
            expanded,
        ),
        ScriptedStep::new(
            "GET",
            &format!("/source/project/alias/{PRODUCT}?rev={SERVICE_MARK}"),
            200,
            PRODUCT_BYTES,
        ),
    ])
    .await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    checkout::checkout_file(
        &remote,
        "project",
        "alias",
        PRODUCT,
        temp.path(),
        &CheckoutOptions {
            revision: Some("1".into()),
            service_files: true,
            link: update::LinkMode::Unexpand,
            ..CheckoutOptions::default()
        },
        &GeneralOptions::default(),
    )
    .await
    .expect("select the package's own service result");
    server.verify().expect("do not expand the link");
    assert_eq!(
        fs::read(temp.path().join(PRODUCT)).expect("file checkout"),
        PRODUCT_BYTES
    );
}

#[tokio::test]
async fn project_checkout_includes_server_service_results_in_package_checkouts() {
    let temp = tempfile::tempdir().expect("tempdir");
    let raw = service_listing(
        2,
        RAW_SOURCE,
        &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{SERVICE_MARK}"/>"#),
        &[],
    );
    let expanded = service_listing(
        2,
        SERVICE_MARK,
        &format!(r#"<serviceinfo code="succeeded" lsrcmd5="{RAW_SOURCE}"/>"#),
        &[(PRODUCT, PRODUCT_BYTES)],
    );
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project/_meta", 200, "<project />"),
        ScriptedStep::new(
            "GET",
            "/source/project",
            200,
            r#"<directory><entry name="pkg"/><entry name="alias"/></directory>"#,
        ),
        ScriptedStep::new("GET", "/source/project/pkg/_meta", 200, "<package />"),
        ScriptedStep::new("GET", "/source/project/pkg?rev=latest", 200, &raw),
        ScriptedStep::new("GET", "/source/project/pkg?rev=latest", 200, &raw),
        ScriptedStep::new("GET", "/source/project/pkg?rev=2&expand=1", 200, expanded),
        ScriptedStep::new(
            "GET",
            &format!("/source/project/pkg/{PRODUCT}?rev={SERVICE_MARK}"),
            200,
            PRODUCT_BYTES,
        ),
        ScriptedStep::new("GET", "/source/project/pkg/_meta", 200, "<package />"),
        ScriptedStep::new("GET", "/source/project/alias/_meta", 200, "<package />"),
        ScriptedStep::new(
            "GET",
            "/source/project/alias?rev=latest",
            200,
            r#"<directory><linkinfo project="project" package="pkg"/></directory>"#,
        ),
    ])
    .await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("project");
    checkout::checkout_project(
        &remote,
        &url,
        "project",
        &root,
        &CheckoutOptions {
            revision: Some("1".into()),
            service_files: true,
            ..CheckoutOptions::default()
        },
        &GeneralOptions::default(),
        |_| (),
        |warning| panic!("unexpected warning: {warning}"),
    )
    .await
    .expect("project checkout with server service files");
    server
        .verify()
        .expect("check out latest source only for native packages");
    assert_eq!(
        fs::read(root.join("pkg").join(PRODUCT)).expect("server output"),
        PRODUCT_BYTES
    );
    assert!(!root.join("alias").exists());
}

#[tokio::test]
async fn deleted_checkout_uses_deleted_sources_without_initializing_a_working_copy() {
    let temp = tempfile::tempdir().expect("tempdir");
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/project/pkg?deleted=1&rev=latest", 200,
            r#"<directory rev="1"><entry name="source" md5="5d41402abc4b2a76b9719d911017c592"/></directory>"#),
        ScriptedStep::new("GET", "/source/project/pkg/source?deleted=1&rev=latest", 200, "hello"),
    ]).await;
    let (client, url) = client(&server, &temp);
    let remote = Remote::new(&client, &url).expect("remote");
    let root = temp.path().join("restored");
    let mut output = String::new();
    checkout::checkout_deleted(
        &remote,
        "project",
        "pkg",
        &root,
        &CheckoutOptions::default(),
        |line| output.push_str(line),
    )
    .await
    .expect("deleted checkout");
    server.verify().expect("deleted checkout transcript");
    assert_eq!(
        output,
        format!(
            "Creating {0}\nRestoring source to {0}\ndone.\n",
            root.display()
        )
    );
    assert_eq!(
        fs::read(root.join("source")).expect("restored source"),
        b"hello"
    );
    assert!(!root.join(".osc").exists());
}
