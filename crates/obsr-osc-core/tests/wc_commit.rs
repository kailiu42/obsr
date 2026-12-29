#![cfg(feature = "test-support")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use obsr_osc_core::api::{ApiClient, ApiError};
use obsr_osc_core::config::{Config, GeneralOptions};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::{ProjectPackages, TrackedPackage};
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep, xml_equal};
use obsr_osc_core::wc::commit::{
    CommitCritical, CommitOptions, CommitOutcome, ProjectCommit, ServicePoll,
};
use obsr_osc_core::wc::{FileState, PackageWc, ProjectWc, WcError};
use tempfile::TempDir;
use url::Url;

const REPOSITORY: &str = r#"<revision rev="repository"><srcmd5>empty</srcmd5></revision>"#;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/upstream-wc/commit_fixtures")
}

fn response(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).expect("upstream response fixture")
}

fn extra_listing(fixture: &str, elements: &str) -> String {
    String::from_utf8(response(fixture))
        .expect("XML fixture")
        .replace("</directory>", &format!("{elements}\n</directory>"))
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).expect("fixture directory");
    for entry in fs::read_dir(from).expect("fixture entries") {
        let entry = entry.expect("fixture entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("fixture type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy fixture");
        }
    }
}

fn client(temp: &TempDir, uri: &str) -> (ApiClient, Url) {
    let oscrc = temp.path().join("oscrc");
    fs::write(
        &oscrc,
        format!("[general]\napiurl={uri}\n[{uri}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("test configuration");
    let host = Config::load(Some(&oscrc), Some(uri), &[], None)
        .expect("config")
        .active;
    let url = host.apiurl.clone();
    (
        ApiClient::secondary(host, temp.path().join("tokens")).expect("client"),
        url,
    )
}

fn checkout(package: &str) -> (TempDir, PackageWc) {
    let temp = tempfile::tempdir().expect("test directory");
    let root = temp.path().join(package);
    copy_tree(&fixtures().join("osctest").join(package), &root);
    let wc = PackageWc::open(&root).expect("open upstream fixture");
    (temp, wc)
}

fn transaction_options<'a>(files: &'a [&'a str]) -> CommitOptions<'a> {
    CommitOptions {
        files,
        user: Some("Admin"),
        display_path: Some(Path::new("")),
        ..CommitOptions::default()
    }
}

struct Transaction<'a> {
    package: &'a str,
    steps: Vec<ScriptedStep>,
}

impl<'a> Transaction<'a> {
    fn new(package: &'a str, upstream: &str) -> Self {
        Self {
            package,
            steps: vec![
                ScriptedStep::new(
                    "GET",
                    &format!("/source/osctest/{package}?rev=latest"),
                    200,
                    response(upstream),
                ),
                ScriptedStep::new(
                    "POST",
                    &format!("/source/osctest/{package}?cmd=getprojectservices"),
                    200,
                    "<services />",
                ),
            ],
        }
    }

    fn filelist(&mut self, extra: &str, body: &str, status: u16, reply: &str) {
        let reply = if status == 200 {
            response(reply)
        } else {
            reply.as_bytes().to_vec()
        };
        self.filelist_response(extra, body, status, reply);
    }

    fn filelist_response(&mut self, extra: &str, body: &str, status: u16, reply: impl AsRef<[u8]>) {
        self.steps.push(
            ScriptedStep::new(
                "POST",
                &format!(
                    "/source/osctest/{}?cmd=commitfilelist&user=Admin&comment={extra}",
                    self.package
                ),
                status,
                reply,
            )
            .with_body(response(body), true),
        );
    }

    fn upload(&mut self, name: &str, status: u16) {
        let content = fs::read(fixtures().join("osctest").join(self.package).join(name))
            .expect("upstream working content");
        self.steps.push(
            ScriptedStep::new(
                "PUT",
                &format!("/source/osctest/{}/{name}?rev=repository", self.package),
                status,
                REPOSITORY,
            )
            .with_body(content, false),
        );
    }

    async fn run(
        self,
        files: &[&str],
    ) -> (TempDir, PackageWc, Result<CommitOutcome, WcError>, String) {
        let (temp, wc) = checkout(self.package);
        let (result, output) = self
            .run_in(
                &temp,
                &wc,
                transaction_options(files),
                &GeneralOptions::default(),
            )
            .await;
        (temp, wc, result, output)
    }

    async fn run_in(
        self,
        temp: &TempDir,
        wc: &PackageWc,
        options: CommitOptions<'_>,
        general: &GeneralOptions,
    ) -> (Result<CommitOutcome, WcError>, String) {
        let server = ScriptedServer::start(self.steps).await;
        let (client, url) = client(temp, &server.uri());
        let remote = Remote::new(&client, &url).expect("remote");
        let mut output = String::new();
        let result = wc
            .commit(&remote, options, general, |line| output.push_str(line))
            .await;
        server.verify().expect("upstream HTTP transcript");
        assert!(
            !wc.store
                .exists("_in_commit")
                .expect("check transaction cleanup")
        );
        (result, output)
    }
}

fn assert_manifest(wc: &PackageWc, expected: &str) {
    assert_manifest_raw(wc, &response(expected));
}

fn assert_manifest_raw(wc: &PackageWc, expected: &[u8]) {
    let actual = wc.store.files_raw().expect("working manifest");
    assert!(
        xml_equal(&actual, expected),
        "expected manifest:\n{}\nactual manifest:\n{}",
        String::from_utf8_lossy(expected),
        String::from_utf8_lossy(&actual),
    );
    let manifest = wc.store.files().expect("typed working manifest");
    for item in manifest.items {
        let obsr_model::xml::directory::DirectoryItem::Entry(entry) = item else {
            continue;
        };
        let name = entry.name.expect("entry name");
        let pristine = wc.store.sources_get_path(&name).expect("cache path");
        if entry.skipped.is_some() {
            assert!(!pristine.exists(), "{name} should not be cached");
        } else {
            use md5::Digest as _;
            let bytes = fs::read(&pristine).expect("pristine contents");
            let md5 = md5::Md5::digest(bytes);
            let expected = entry.md5.expect("manifest digest");
            let expected = expected.as_str().as_bytes();
            for (byte, hex) in md5.iter().zip(expected.as_chunks::<2>().0) {
                let hex = std::str::from_utf8(hex).expect("ASCII manifest digest");
                assert_eq!(
                    *byte,
                    u8::from_str_radix(hex, 16).expect("hexadecimal manifest digest"),
                    "cache digest for {name}"
                );
            }
        }
    }
}

fn assert_states(wc: &PackageWc, expected: &[(&str, FileState)]) {
    let options = GeneralOptions::default();
    let reopened =
        PackageWc::open(wc.store.root()).expect("updated working copy must be consistent");
    for (name, state) in expected {
        assert_eq!(
            reopened.status(name, &options).expect("file status"),
            *state,
            "status for {name}"
        );
    }
}

use FileState::{Added, Conflict, Deleted, Missing, Modified, Skipped, Unchanged};

fn simple_transaction() -> Transaction<'static> {
    let mut tx = Transaction::new("simple", "testSimple_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testSimple_lfilelist",
        200,
        "testSimple_missingfilelist",
    );
    tx
}

#[tokio::test]
async fn simple() {
    let mut tx = simple_transaction();
    tx.upload("nochange", 200);
    tx.filelist("", "testSimple_lfilelist", 200, "testSimple_cfilesremote");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    nochange\nTransmitting file data .\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testSimple_cfilesremote");
    assert_states(
        &wc,
        &[
            ("nochange", Unchanged),
            ("foo", Unchanged),
            ("merge", Unchanged),
        ],
    );
}

#[tokio::test]
async fn addfile() {
    let mut tx = Transaction::new("add", "testAddfile_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testAddfile_lfilelist",
        200,
        "testAddfile_missingfilelist",
    );
    tx.upload("add", 200);
    tx.filelist("", "testAddfile_lfilelist", 200, "testAddfile_cfilesremote");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    add\nTransmitting file data .\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testAddfile_cfilesremote");
    assert!(!wc.store.exists("_to_be_added").expect("addition list"));
    assert_states(
        &wc,
        &[
            ("add", Unchanged),
            ("foo", Unchanged),
            ("merge", Unchanged),
            ("nochange", Unchanged),
        ],
    );
}

#[tokio::test]
async fn deletefile() {
    let mut tx = Transaction::new("delete", "testDeletefile_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testDeletefile_lfilelist",
        200,
        "testDeletefile_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Deleting    nochange\nTransmitting file data \nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testDeletefile_cfilesremote");
    assert!(!wc.store.exists("_to_be_deleted").expect("deletion list"));
    assert!(!wc.store.sources_is_file("nochange").expect("pristine path"));
    assert!(!wc.store.root().join("nochange").exists());
    assert_states(&wc, &[("foo", Unchanged), ("merge", Unchanged)]);
}

#[tokio::test]
async fn conflictfile() {
    let tx = Transaction::new("conflict", "testConflictfile_filesremote");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(
        result.expect("conflict stops commit"),
        CommitOutcome::Skipped
    );
    assert_eq!(
        output,
        "Please resolve all conflicts before committing using \"osc resolved FILE\"!\n"
    );
    assert_manifest(&wc, "testConflictfile_filesremote");
    assert_eq!(wc.store.in_conflict().expect("conflict list"), ["merge"]);
    assert_states(&wc, &[("merge", Conflict)]);
}

#[tokio::test]
async fn nochanges() {
    let tx = Transaction::new("nochanges", "testNoChanges_filesremote");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("no changes"), CommitOutcome::Skipped);
    assert_eq!(output, "nothing to do for package nochanges\n");
    assert_states(
        &wc,
        &[
            ("foo", Skipped),
            ("merge", Missing),
            ("nochange", Unchanged),
        ],
    );
}

#[tokio::test]
async fn multiple() {
    let mut tx = Transaction::new("multiple", "testMultiple_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testMultiple_lfilelist",
        200,
        "testMultiple_missingfilelist",
    );
    for name in ["nochange", "add", "add2"] {
        tx.upload(name, 200);
    }
    tx.filelist(
        "",
        "testMultiple_lfilelist",
        200,
        "testMultiple_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Deleting    foo\nDeleting    merge\nSending    nochange\nSending    add\nSending    add2\nTransmitting file data ...\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testMultiple_cfilesremote");
    assert!(!wc.store.exists("_to_be_added").expect("addition list"));
    assert!(!wc.store.exists("_to_be_deleted").expect("deletion list"));
    assert!(!wc.store.sources_is_file("foo").expect("pristine path"));
    assert!(!wc.store.sources_is_file("merge").expect("pristine path"));
    assert_states(
        &wc,
        &[
            ("add", Unchanged),
            ("add2", Unchanged),
            ("nochange", Unchanged),
        ],
    );
}

#[tokio::test]
async fn partial() {
    let mut tx = Transaction::new("multiple", "testPartial_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testPartial_lfilelist",
        200,
        "testPartial_missingfilelist",
    );
    tx.upload("add", 200);
    tx.upload("nochange", 200);
    tx.filelist("", "testPartial_lfilelist", 200, "testPartial_cfilesremote");
    let (_temp, wc, result, output) = tx.run(&["foo", "add", "nochange"]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Deleting    foo\nSending    nochange\nSending    add\nTransmitting file data ..\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testPartial_cfilesremote");
    assert_eq!(wc.store.to_be_added().expect("addition list"), ["add2"]);
    assert_eq!(wc.store.to_be_deleted().expect("deletion list"), ["merge"]);
    assert_states(
        &wc,
        &[
            ("add2", Added),
            ("merge", Deleted),
            ("add", Unchanged),
            ("nochange", Unchanged),
        ],
    );
}

#[tokio::test]
async fn interrupt() {
    let mut tx = simple_transaction();
    tx.upload("nochange", 500);
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert!(matches!(result, Err(WcError::Api(ApiError::Http { .. }))));
    assert_eq!(output, "Sending    nochange\nTransmitting file data .");
    assert_manifest(&wc, "testSimple_filesremote");
    assert_states(&wc, &[("nochange", Modified)]);
}

#[tokio::test]
async fn allstates() {
    let mut tx = Transaction::new("allstates", "testPartial_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testAllStates_lfilelist",
        200,
        "testAllStates_missingfilelist",
    );
    for name in ["add", "missing", "nochange"] {
        tx.upload(name, 200);
    }
    let service_entries = r#"
  <entry name="_service:generated" md5="ffffffffffffffffffffffffffffffff" mtime="1" size="4" />
  <entry name="_service_generated" md5="ffffffffffffffffffffffffffffffff" mtime="1" size="4" />
"#;
    tx.filelist_response(
        "",
        "testAllStates_lfilelist",
        200,
        extra_listing("testAllStates_cfilesremote", service_entries),
    );
    let (temp, wc) = checkout(tx.package);
    wc.store
        .set_size_limit(Some(1))
        .expect("checkout size limit");
    let mut general = GeneralOptions::default();
    general.include_files.push("*.txt".into());
    general.exclude_files.push("add".into());
    let (result, output) = tx
        .run_in(&temp, &wc, transaction_options(&[]), &general)
        .await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Deleting    foo\nSending    missing\nSending    nochange\nSending    add\nTransmitting file data ...\nCommitted revision 2.\n"
    );
    assert_manifest_raw(
        &wc,
        extra_listing(
            "testAllStates_expfiles",
            &service_entries.replace("size=\"4\"", "size=\"4\" skipped=\"true\""),
        )
        .as_bytes(),
    );
    assert!(!wc.store.exists("_to_be_added").expect("addition list"));
    assert!(!wc.store.exists("_to_be_deleted").expect("deletion list"));
    assert!(!wc.store.sources_is_file("foo").expect("pristine path"));
    assert_states(
        &wc,
        &[
            ("add", Unchanged),
            ("nochange", Unchanged),
            ("merge", Missing),
            ("missing", Unchanged),
            ("skipped", Skipped),
            ("test", Unchanged),
            ("_service:generated", Skipped),
            ("_service_generated", Skipped),
        ],
    );
}

#[tokio::test]
async fn remoteexists() {
    let mut tx = Transaction::new("add", "testAddfile_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testAddfile_lfilelist",
        200,
        "testAddfile_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    add\nTransmitting file data \nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testAddfile_cfilesremote");
    assert!(!wc.store.exists("_to_be_added").expect("addition list"));
    assert_states(
        &wc,
        &[
            ("add", Unchanged),
            ("foo", Unchanged),
            ("merge", Unchanged),
            ("nochange", Unchanged),
        ],
    );
}

#[tokio::test]
async fn expand() {
    let mut tx = Transaction::new("branch", "testExpand_filesremote");
    tx.filelist(
        "&withvalidate=1&keeplink=1",
        "testExpand_lfilelist",
        200,
        "testExpand_missingfilelist",
    );
    tx.upload("simple", 200);
    tx.filelist(
        "&keeplink=1",
        "testExpand_lfilelist",
        200,
        "testExpand_cfilesremote",
    );
    tx.steps.push(ScriptedStep::new(
        "GET",
        "/source/osctest/branch?rev=87ea02aede261b0267aabaa97c756e7a",
        200,
        response("testExpand_expandedfilesremote"),
    ));
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    simple\nTransmitting file data .\nCommitted revision 7.\n"
    );
    assert_manifest(&wc, "testExpand_expandedfilesremote");
    assert_states(&wc, &[("simple", Unchanged)]);
}

#[tokio::test]
async fn added_missing() {
    let tx = Transaction::new("added_missing", "testAddedMissing_filesremote");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(
        result.expect("missing file stops commit"),
        CommitOutcome::Skipped
    );
    assert_eq!(output, "file 'add' is marked as 'A' but does not exist\n");
    assert_states(&wc, &[("add", Missing)]);
}

#[tokio::test]
async fn added_missing2() {
    let mut tx = Transaction::new("added_missing", "testAddedMissing_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testAddedMissing_lfilelist",
        200,
        "testAddedMissing_missingfilelist",
    );
    tx.upload("bar", 200);
    tx.filelist(
        "",
        "testAddedMissing_lfilelist",
        200,
        "testAddedMissing_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&["bar"]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    bar\nTransmitting file data .\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testAddedMissing_cfileslocal");
    assert_states(&wc, &[("add", Missing), ("bar", Unchanged)]);
}

#[tokio::test]
async fn commitfilelist_error() {
    let mut tx = simple_transaction();
    tx.upload("nochange", 200);
    tx.filelist("", "testSimple_lfilelist", 500, "an error occured");
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert!(matches!(result, Err(WcError::Api(ApiError::Http { .. }))));
    assert_eq!(output, "Sending    nochange\nTransmitting file data .");
    assert_manifest(&wc, "testSimple_filesremote");
    assert_states(&wc, &[("nochange", Modified)]);
}

#[tokio::test]
async fn empty_missing_reply_does_not_accept_a_commit() {
    let mut tx = simple_transaction();
    tx.upload("nochange", 200);
    tx.filelist_response(
        "",
        "testSimple_lfilelist",
        200,
        r#"<directory rev="2" error="missing" />"#,
    );
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert!(
        result
            .expect_err("the server still reports an error")
            .to_string()
            .starts_with("server does not accept filelist:")
    );
    assert_eq!(output, "Sending    nochange\nTransmitting file data .");
    let old_manifest = fixtures().join("osctest/simple/.osc/_files");
    assert_eq!(
        wc.store.files_raw().expect("manifest after failed commit"),
        fs::read(old_manifest).expect("manifest before commit")
    );
    assert_manifest(&wc, "testSimple_filesremote");
    assert_states(&wc, &[("nochange", Modified)]);
}

#[tokio::test]
async fn staging_failure_stops_before_sending_a_filelist() {
    let (temp, wc) = checkout("simple");
    let tx = Transaction::new("simple", "testSimple_filesremote");
    let server = ScriptedServer::start(tx.steps).await;
    let (client, url) = client(&temp, &server.uri());
    let remote = Remote::new(&client, &url).expect("remote");
    let result = wc
        .commit(
            &remote,
            transaction_options(&[]),
            &GeneralOptions::default(),
            |line| {
                if line == "Sending    nochange\n" {
                    fs::remove_file(wc.store.root().join("nochange"))
                        .expect("remove working file after selection");
                }
            },
        )
        .await;
    assert!(
        matches!(result, Err(WcError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound)
    );
    server.verify().expect("no commitfilelist was submitted");
    assert_manifest(&wc, "testSimple_filesremote");
    assert!(!wc.store.exists("_in_commit").expect("staging cleanup"));
}

#[tokio::test]
async fn simple_sha256() {
    let mut tx = Transaction::new("simple", "testSimple_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testSimple_lfilelist",
        200,
        "testSimple_missingfilelistwithSHA",
    );
    tx.filelist(
        "",
        "testSimple_lfilelistwithSHA",
        200,
        "testSimple_missingfilelistwithSHAsum",
    );
    tx.upload("nochange", 200);
    tx.filelist(
        "",
        "testSimple_lfilelistwithSHA",
        200,
        "testSimple_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    nochange\nTransmitting file data .\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testSimple_cfilesremote");
    assert_states(
        &wc,
        &[
            ("nochange", Unchanged),
            ("foo", Unchanged),
            ("merge", Unchanged),
        ],
    );
}

#[tokio::test]
async fn added_missing2_sha256() {
    let mut tx = Transaction::new("added_missing", "testAddedMissing_filesremote");
    tx.filelist(
        "&withvalidate=1",
        "testAddedMissing_lfilelist",
        200,
        "testAddedMissing_missingfilelistwithSHA",
    );
    tx.filelist(
        "",
        "testAddedMissing_lfilelistwithSHA",
        200,
        "testAddedMissing_missingfilelistwithSHAsum",
    );
    tx.upload("bar", 200);
    tx.filelist(
        "",
        "testAddedMissing_lfilelistwithSHA",
        200,
        "testAddedMissing_cfilesremote",
    );
    let (_temp, wc, result, output) = tx.run(&["bar"]).await;
    assert_eq!(result.expect("commit"), CommitOutcome::Committed);
    assert_eq!(
        output,
        "Sending    bar\nTransmitting file data .\nCommitted revision 2.\n"
    );
    assert_manifest(&wc, "testAddedMissing_cfileslocal");
    assert_states(&wc, &[("add", Missing), ("bar", Unchanged)]);
}

#[tokio::test]
async fn rejects_unknown_inherited_service_before_upload_after_project_fallback() {
    let mut tx = Transaction::new("simple", "testSimple_filesremote");
    tx.steps.pop();
    tx.steps.push(
        ScriptedStep::new(
            "POST",
            "/source/osctest/simple?cmd=getprojectservices",
            404,
            "",
        )
        .with_response_header("X-Opensuse-Errorcode", "unknown_package"),
    );
    tx.steps.push(ScriptedStep::new(
        "POST",
        "/source/osctest/_project?cmd=getprojectservices",
        200,
        r#"<services><service name="sample" mode="trylocal" /></services>"#,
    ));
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert!(
        result
            .expect_err("unsupported service should stop the commit")
            .to_string()
            .contains("sample")
    );
    assert_eq!(output, "");
    assert_manifest(&wc, "testSimple_filesremote");
    assert_states(&wc, &[("nochange", Modified)]);
}

#[tokio::test]
async fn project_service_lookup_errors_stop_commit_before_services_or_upload() {
    const PACKAGE: &str = "/source/osctest/simple?cmd=getprojectservices";
    const PROJECT: &str = "/source/osctest/_project?cmd=getprojectservices";
    for (path, status, label) in [
        (PACKAGE, 403, "permission_denied"),
        (PACKAGE, 404, "unknown_project"),
        (PROJECT, 403, "permission_denied"),
        (PROJECT, 404, "unknown_package"),
    ] {
        let (temp, wc) = checkout("simple");
        let root = wc.store.root();
        let definition = root.join("_service");
        let local = br#"<services><service name="set_version" mode="localonly"/></services>"#;
        fs::write(&definition, local).expect("write local service");
        let generated = root.join("_service:set_version:previous.spec");
        fs::write(&generated, b"previous result").expect("write prior service result");
        let manifest = wc.store.files_raw().expect("manifest before commit");

        let mut tx = Transaction::new("simple", "testSimple_filesremote");
        tx.steps.pop();
        if path == PROJECT {
            tx.steps.push(
                ScriptedStep::new("POST", PACKAGE, 404, "")
                    .with_response_header("X-Opensuse-Errorcode", "unknown_package"),
            );
        }
        tx.steps.push(
            ScriptedStep::new("POST", path, status, "")
                .with_response_header("X-Opensuse-Errorcode", label),
        );
        let (result, output) = tx
            .run_in(
                &temp,
                &wc,
                transaction_options(&[]),
                &GeneralOptions::default(),
            )
            .await;
        let Err(WcError::Api(error @ ApiError::Http { code, .. })) = result else {
            panic!("expected HTTP lookup error from {path}, got {result:?}");
        };
        assert_eq!(code.as_u16(), status);
        assert_eq!(error.error_code(), Some(label));
        assert_eq!(output, "");
        assert_eq!(
            wc.store.files_raw().expect("manifest after commit"),
            manifest
        );
        assert_eq!(fs::read(definition).expect("local service"), local);
        assert_eq!(
            fs::read(generated).expect("prior result"),
            b"previous result"
        );
        assert_states(&wc, &[("nochange", Modified)]);
        assert!(!root.join(".old").exists());
    }
}

#[tokio::test]
async fn retries_at_most_three_missing_upload_rounds() {
    let mut tx = simple_transaction();
    for _ in 0..3 {
        tx.upload("nochange", 200);
        tx.filelist(
            "",
            "testSimple_lfilelist",
            200,
            "testSimple_missingfilelist",
        );
    }
    let (_temp, wc, result, output) = tx.run(&[]).await;
    assert!(
        result
            .expect_err("server did not accept the manifest")
            .to_string()
            .starts_with("server does not accept filelist:")
    );
    assert_eq!(output, "Sending    nochange\nTransmitting file data ...");
    assert_manifest(&wc, "testSimple_filesremote");
    assert_states(&wc, &[("nochange", Modified)]);
}

fn pending_service_transaction() -> (Transaction<'static>, String) {
    let mut tx = simple_transaction();
    tx.upload("nochange", 200);
    let running = extra_listing(
        "testSimple_cfilesremote",
        r#"<serviceinfo code="running" />"#,
    );
    tx.filelist_response("", "testSimple_lfilelist", 200, &running);
    (tx, running)
}

fn service_poll_options() -> CommitOptions<'static> {
    CommitOptions {
        service_poll: ServicePoll {
            interval: Duration::ZERO,
            attempts: 3,
        },
        ..transaction_options(&[])
    }
}

#[tokio::test]
async fn ongoing_service_warns_without_updating_after_the_poll_limit() {
    let (mut tx, running) = pending_service_transaction();
    for _ in 0..3 {
        tx.steps.push(ScriptedStep::new(
            "GET",
            "/source/osctest/simple",
            200,
            &running,
        ));
    }
    let (temp, wc) = checkout(tx.package);
    let (result, output) = tx
        .run_in(
            &temp,
            &wc,
            service_poll_options(),
            &GeneralOptions::default(),
        )
        .await;
    assert_eq!(
        result.expect("service wait limit is not a commit failure"),
        CommitOutcome::Committed
    );
    assert!(output.contains("Committed revision 2."));
    assert!(output.contains("Warning: server-side source services are still running"));
    assert!(output.contains("osc up"));
    assert_manifest_raw(&wc, running.as_bytes());
    assert_states(&wc, &[("nochange", Unchanged)]);
}

#[tokio::test]
async fn noservice_skips_local_steps_but_completed_server_service_refreshes_committed_revision() {
    let (mut tx, running) = pending_service_transaction();
    tx.steps.remove(1); // --noservice does not request project services.
    let succeeded = running.replace(r#"code="running""#, r#"code="succeeded""#);
    tx.steps.extend([
        ScriptedStep::new("GET", "/source/osctest/simple", 200, running),
        ScriptedStep::new("GET", "/source/osctest/simple", 200, &succeeded),
        ScriptedStep::new("GET", "/source/osctest/simple?rev=2", 200, &succeeded),
        ScriptedStep::new(
            "GET",
            "/source/osctest/simple/_meta",
            200,
            r#"<package name="simple" project="osctest" />"#,
        ),
    ]);
    let (temp, wc) = checkout(tx.package);
    fs::write(wc.store.root().join("_service"), b"invalid local XML")
        .expect("a definition that must not be read with --noservice");
    let (result, output) = tx
        .run_in(
            &temp,
            &wc,
            CommitOptions {
                skip_local_services: true,
                ..service_poll_options()
            },
            &GeneralOptions::default(),
        )
        .await;
    assert_eq!(
        result.expect("commit and service update"),
        CommitOutcome::Committed
    );
    assert!(!output.contains("still running"));
    assert!(output.contains("At revision 2."));
    assert_manifest_raw(&wc, succeeded.as_bytes());
    assert_states(&wc, &[("nochange", Unchanged)]);
}

#[tokio::test]
async fn poll_does_not_treat_a_concurrent_head_as_the_committed_service_run() {
    let (mut tx, running) = pending_service_transaction();
    let next_head = running
        .replacen(r#"rev="2""#, r#"rev="3""#, 1)
        .replace(r#"code="running""#, r#"code="succeeded""#);
    tx.steps.push(ScriptedStep::new(
        "GET",
        "/source/osctest/simple",
        200,
        next_head,
    ));
    let (temp, wc) = checkout(tx.package);
    let (result, output) = tx
        .run_in(
            &temp,
            &wc,
            service_poll_options(),
            &GeneralOptions::default(),
        )
        .await;
    assert_eq!(
        result.expect("revision 2 was already committed"),
        CommitOutcome::Committed
    );
    assert!(output.contains("server no longer reports this revision's source service run"));
    assert_manifest_raw(&wc, running.as_bytes());
}

#[tokio::test]
async fn failed_server_service_reports_its_error_and_refreshes_the_committed_revision() {
    let (mut tx, running) = pending_service_transaction();
    let failed = running.replace(
        r#"<serviceinfo code="running" />"#,
        r#"<serviceinfo code="failed"><error>checksum mismatch</error></serviceinfo>"#,
    );
    tx.steps.extend([
        ScriptedStep::new("GET", "/source/osctest/simple", 200, &failed),
        ScriptedStep::new("GET", "/source/osctest/simple?rev=2", 200, &failed),
        ScriptedStep::new(
            "GET",
            "/source/osctest/simple/_meta",
            200,
            r#"<package name="simple" project="osctest" />"#,
        ),
    ]);
    let (temp, wc) = checkout(tx.package);
    let (result, output) = tx
        .run_in(
            &temp,
            &wc,
            service_poll_options(),
            &GeneralOptions::default(),
        )
        .await;
    assert_eq!(
        result.expect("service failed after acceptance"),
        CommitOutcome::Committed
    );
    assert!(output.contains("server-side source services failed: checksum mismatch"));
    assert_manifest_raw(&wc, failed.as_bytes());
}

#[tokio::test]
async fn commits_base_changes_from_a_service_mark_checkout_without_submitting_generated_files() {
    const SOURCE: &str = "2df1eacfe03a3bec2112529e7f4dc39a";
    const MARK: &str = "0123456789abcdef0123456789abcdef";
    let mut tx = simple_transaction();
    tx.steps[0] = ScriptedStep::new(
        "GET",
        "/source/osctest/simple?rev=latest",
        200,
        extra_listing(
            "testSimple_filesremote",
            &format!(r#"<serviceinfo code="succeeded" xsrcmd5="{MARK}" />"#),
        ),
    );
    tx.upload("nochange", 200);
    tx.filelist("", "testSimple_lfilelist", 200, "testSimple_cfilesremote");
    let (temp, wc) = checkout(tx.package);
    let generated = "_service:set_version:generated.spec";
    let manifest = extra_listing(
        "testSimple_filesremote",
        &format!(
            r#"<serviceinfo lsrcmd5="{SOURCE}" />
<entry name="{generated}" md5="ffffffffffffffffffffffffffffffff" skipped="true" />"#
        ),
    )
    .replacen(r#"rev="1""#, &format!(r#"rev="{MARK}""#), 1)
    .replacen(
        &format!(r#"srcmd5="{SOURCE}""#),
        &format!(r#"srcmd5="{MARK}""#),
        1,
    );
    wc.store
        .set_files_raw(manifest.as_bytes())
        .expect("service-expanded manifest");
    fs::write(wc.store.root().join(generated), b"generated output").expect("generated source");
    let (result, output) = tx
        .run_in(
            &temp,
            &wc,
            transaction_options(&[]),
            &GeneralOptions::default(),
        )
        .await;
    assert_eq!(
        result.expect("matching unexpanded revision"),
        CommitOutcome::Committed
    );
    assert!(output.contains("Committed revision 2."));
    assert_manifest(&wc, "testSimple_cfilesremote");
}

#[tokio::test]
async fn project_commits_creates_and_deletes_packages() {
    let temp = tempfile::tempdir().expect("project sandbox");
    let root = temp.path().join("osctest");
    let upstream = fixtures().join("osctest");
    fs::create_dir(&root).expect("project");
    copy_tree(&upstream.join(".osc"), &root.join(".osc"));
    for name in ["simple", "delete"] {
        copy_tree(&upstream.join(name), &root.join(name));
    }
    copy_tree(&upstream.join("simple"), &root.join("new"));
    let new_store =
        obsr_osc_core::store::Store::open(&root.join("new")).expect("new package store");
    new_store
        .set_package(Some("new"))
        .expect("new package name");
    new_store
        .set_files_raw(b"<directory />")
        .expect("empty pristine manifest");
    new_store
        .set_metadata_raw(None)
        .expect("no metadata before the first commit");
    for name in ["foo", "merge", "nochange"] {
        new_store
            .sources_delete_file(name)
            .expect("clear cached file");
    }
    new_store
        .set_to_be_added(Some(&["nochange".to_owned()]))
        .expect("stage a file in the new package");
    let project = ProjectWc::open(&root).expect("project working copy");
    project
        .store
        .set_packages(Some(&ProjectPackages {
            name: "osctest".into(),
            packages: [
                TrackedPackage {
                    name: "simple".into(),
                    state: " ".into(),
                },
                TrackedPackage {
                    name: "delete".into(),
                    state: "D".into(),
                },
                TrackedPackage {
                    name: "new".into(),
                    state: "A".into(),
                },
            ]
            .into(),
        }))
        .expect("project fixture package tracking");
    let mut tx = simple_transaction();
    tx.steps.insert(
        0,
        ScriptedStep::new(
            "GET",
            "/source/osctest",
            200,
            r#"<directory><entry name="simple" /><entry name="delete" /></directory>"#,
        ),
    );
    tx.upload("nochange", 200);
    tx.filelist("", "testSimple_lfilelist", 200, "testSimple_cfilesremote");
    tx.steps.push(ScriptedStep::new(
        "DELETE",
        "/source/osctest/delete?force=1",
        200,
        "",
    ));
    let new_meta = r#"<package project="osctest" name="new"><title /><description /></package>"#;
    let new_manifest = r#"<directory rev="1"><entry name="nochange" md5="382588b92f5976de693f44c4d6df27b7" /></directory>"#;
    tx.steps.extend([
        ScriptedStep::new("GET", "/source/osctest/new/_meta", 404, ""),
        ScriptedStep::new("PUT", "/source/osctest/new/_meta", 200, "")
            .with_body(r#"<package name="new"><title /><description /></package>"#, true),
        ScriptedStep::new("GET", "/source/osctest/new?rev=latest", 200, "<directory />"),
        ScriptedStep::new("POST", "/source/osctest/new?cmd=getprojectservices", 200, "<services />"),
        ScriptedStep::new("POST", "/source/osctest/new?cmd=commitfilelist&withvalidate=1&user=Admin&comment=", 200, new_manifest)
            .with_body(r#"<directory><entry name="nochange" md5="382588b92f5976de693f44c4d6df27b7" /></directory>"#, true),
        ScriptedStep::new("GET", "/source/osctest/new/_meta", 200, new_meta),
    ]);
    let server = ScriptedServer::start(tx.steps).await;
    let (client, url) = client(&temp, &server.uri());
    let remote = Remote::new(&client, &url).expect("remote");
    let mut commit = ProjectCommit::open(&project, &remote)
        .await
        .expect("project commit");
    let options = GeneralOptions::default();
    let mut output = String::new();
    for name in ["simple", "delete", "new"] {
        let package = PackageWc::open(&root.join(name)).expect("package working copy");
        commit
            .apply(
                &remote,
                name,
                Some(&package),
                CommitOptions {
                    user: Some("Admin"),
                    force: true,
                    display_path: Some(Path::new(name)),
                    ..CommitOptions::default()
                },
                &options,
                |line| output.push_str(line),
            )
            .await
            .expect("apply package commit");
    }
    server.verify().expect("project commit transcript");
    assert_eq!(
        output,
        "Sending    simple/nochange\nTransmitting file data .\nCommitted revision 2.\n\
                        Deleting    delete\nSending meta data...\nDone.\nSending    new\nSending    new/nochange\n\
                        Transmitting file data \nCommitted revision 1.\n"
    );
    let tracked = project
        .tracked_packages()
        .expect("updated tracker")
        .packages;
    assert_eq!(
        tracked
            .iter()
            .map(|row| (row.name.as_str(), row.state.as_str()))
            .collect::<Vec<_>>(),
        [("simple", " "), ("new", " ")]
    );
    assert!(!root.join("delete/.osc").exists());
    assert!(
        root.join("delete/foo").is_file(),
        "leave surviving work files alone"
    );
    assert_manifest(
        &PackageWc::open(&root.join("simple")).expect("updated package"),
        "testSimple_cfilesremote",
    );
    let new = PackageWc::open(&root.join("new")).expect("new tracked package");
    assert_states(&new, &[("nochange", Unchanged)]);
    assert!(xml_equal(
        &new.store
            .read_file("_meta")
            .expect("cached metadata")
            .expect("new package metadata"),
        new_meta.as_bytes()
    ));
}

#[tokio::test]
async fn stop_waits_for_an_accepted_expanded_commit() {
    use std::sync::Arc;

    use tokio::sync::Notify;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let (temp, wc) = checkout("branch");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/source/osctest/branch"))
        .and(query_param("rev", "latest"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(response("testExpand_filesremote")))
        .expect(1)
        .mount(&server)
        .await;
    let staged = wc
        .store
        .path("_in_commit")
        .expect("staging path")
        .join("simple");
    let expected_snapshot = fs::read(wc.store.root().join("simple")).expect("working snapshot");
    Mock::given(method("POST"))
        .and(path("/source/osctest/branch"))
        .and(query_param("cmd", "commitfilelist"))
        .respond_with(move |_: &Request| {
            assert_eq!(
                fs::read(&staged).expect("snapshot at the first commitfilelist POST"),
                expected_snapshot,
            );
            ResponseTemplate::new(200).set_body_bytes(response("testExpand_cfilesremote"))
        })
        .expect(1)
        .mount(&server)
        .await;
    let expanded_requested = Arc::new(Notify::new());
    let requested = expanded_requested.clone();
    Mock::given(method("GET"))
        .and(path("/source/osctest/branch"))
        .and(query_param("rev", "87ea02aede261b0267aabaa97c756e7a"))
        .respond_with(move |_: &Request| {
            requested.notify_one();
            ResponseTemplate::new(200)
                .set_body_bytes(response("testExpand_expandedfilesremote"))
                .set_delay(Duration::from_millis(50))
        })
        .expect(1)
        .mount(&server)
        .await;
    let (client, url) = client(&temp, &server.uri());
    let remote = Remote::new(&client, &url).expect("remote");
    let critical = CommitCritical::default();
    let general = GeneralOptions::default();
    let commit = wc.commit(
        &remote,
        CommitOptions {
            critical: Some(&critical),
            skip_local_services: true,
            ..CommitOptions::default()
        },
        &general,
        |_| (),
    );
    tokio::pin!(commit);
    tokio::select! {
        () = expanded_requested.notified() => {}
        result = &mut commit => panic!("commit finished before final manifest GET: {result:?}"),
    }
    assert_states(&wc, &[("simple", Modified)]);
    tokio::select! {
        biased;
        () = critical.wait_for_safe_stop() => {}
        result = &mut commit => { assert_eq!(result.expect("commit"), CommitOutcome::Committed); }
    }
    assert_manifest(&wc, "testExpand_expandedfilesremote");
    assert_states(&wc, &[("simple", Unchanged)]);
}
