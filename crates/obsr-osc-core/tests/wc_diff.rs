use std::fs;
use std::path::{Path, PathBuf};

use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::wc::diff::Unversioned;
use obsr_osc_core::wc::{PackageWc, WcError};
use tempfile::TempDir;

const ADDED: &str =
    "--- toadd1\t(revision 0)\n+++ toadd1\t(revision 0)\n@@ -0,0 +1,1 @@\n+toadd1\n";
const MODIFIED: &str = "--- nochange\t(revision 2)\n+++ nochange\t(working copy)\n\
    @@ -1 +1,2 @@\n-This file didn't change.\n+This file didn't change but\n+is modified.\n";
const REMOVED: &str =
    "--- somefile\t(revision 2)\n+++ somefile\t(working copy)\n@@ -1,1 +0,0 @@\n-some content\n";
const REPLACED: &str = "--- replaced\t(revision 2)\n+++ replaced\t(working copy)\n@@ -1 +1 @@\n-yet another file\n+foo replaced\n";

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/upstream-wc/difffile_fixtures")
}

fn copy_tree(from: &Path, into: &Path) {
    fs::create_dir(into).expect("create a fixture directory");
    for entry in fs::read_dir(from).expect("read fixture directory") {
        let entry = entry.expect("read fixture entry");
        let target = into.join(entry.file_name());
        if entry.file_type().expect("read fixture type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy fixture file");
        }
    }
}

fn fixture(name: &str) -> (TempDir, PackageWc) {
    let temp = tempfile::tempdir().expect("create working-copy sandbox");
    let path = temp.path().join(name);
    copy_tree(&fixture_root().join("osctest").join(name), &path);
    let wc = PackageWc::open(&path).expect("open and migrate fixture");
    (temp, wc)
}

fn expected(sections: &[(&str, &str)]) -> Vec<u8> {
    sections
        .iter()
        .flat_map(|(name, body)| {
            format!("Index: {name}\n===================================================================\n{body}")
                .into_bytes()
        })
        .collect()
}

fn local(fixture_name: &str, files: &[&str]) -> Result<Vec<u8>, WcError> {
    let (_temp, wc) = fixture(fixture_name);
    wc.local_diff(files, Unversioned::Error, &GeneralOptions::default())
}

#[test]
fn diff_unmodified() {
    assert_eq!(local("simple", &["merge"]).expect("diff"), b"");
}

#[test]
fn diff_added() {
    assert_eq!(
        local("simple", &["toadd1"]).expect("diff"),
        expected(&[("toadd1", ADDED)])
    );
}

#[test]
fn diff_added_unterminated_line_has_a_terminated_marker() {
    let (_temp, wc) = fixture("simple");
    fs::write(wc.store.root().join("toadd1"), b"unterminated").expect("write added file");
    assert_eq!(
        wc.local_diff(&["toadd1"], Unversioned::Error, &GeneralOptions::default())
            .expect("diff"),
        expected(&[(
            "toadd1",
            "--- toadd1\t(revision 0)\n+++ toadd1\t(revision 0)\n@@ -0,0 +1,1 @@\n+unterminated\n\\ No newline at end of file\n"
        )])
    );
}

#[test]
fn diff_removed() {
    assert_eq!(
        local("simple", &["somefile"]).expect("diff"),
        expected(&[("somefile", REMOVED)])
    );
}

#[test]
fn diff_missing() {
    assert_eq!(local("simple", &["missing"]).expect("diff"), b"");
}

#[test]
fn diff_replaced() {
    assert_eq!(
        local("simple", &["replaced"]).expect("diff"),
        expected(&[("replaced", REPLACED)])
    );
}

#[test]
fn diff_skipped() {
    assert_eq!(local("simple", &["skipped"]).expect("diff"), b"");
}

#[test]
fn diff_conflict() {
    assert_eq!(
        local("simple", &["foo"]).expect("diff"),
        expected(&[(
            "foo",
            "--- foo\t(revision 2)\n+++ foo\t(working copy)\n@@ -1 +1,5 @@\n\
             +<<<<<<< foo.mine\n+This is no test.\n+=======\n\x20This is a simple test.\n+>>>>>>> foo.r2\n"
        )])
    );
}

#[test]
fn diff_modified() {
    assert_eq!(
        local("simple", &["nochange"]).expect("diff"),
        expected(&[("nochange", MODIFIED)])
    );
}

#[test]
fn diff_unversioned() {
    let (_temp, wc) = fixture("simple");
    let options = GeneralOptions::default();
    assert_eq!(
        wc.local_diff(&["toadd2"], Unversioned::Error, &options)
            .expect_err("unversioned file must fail")
            .to_string(),
        "file 'toadd2' is not under version control"
    );
    assert_eq!(
        wc.local_diff(&["toadd2", "nochange"], Unversioned::Ignore, &options)
            .expect("commit diff omits unversioned files"),
        expected(&[("nochange", MODIFIED)])
    );
}

#[test]
fn diff_added_missing() {
    assert_eq!(
        local("simple", &["addedmissing"])
            .expect_err("missing scheduled addition must fail")
            .to_string(),
        "file 'addedmissing' is marked as 'A' but does not exist\n(either add the missing file or revert it)"
    );
}

#[test]
fn diff_multiple_files() {
    assert_eq!(
        local("simple", &["somefile", "toadd1", "nochange"]).expect("diff"),
        expected(&[
            ("nochange", MODIFIED),
            ("toadd1", ADDED),
            ("somefile", REMOVED)
        ])
    );
}

#[test]
fn diff_replaced_empty_todo() {
    assert_eq!(
        local("replaced", &[]).expect("diff"),
        expected(&[("replaced", REPLACED)])
    );
}

#[test]
fn diff_binary_added() {
    assert_eq!(
        local("binary", &["binary_added"]).expect("diff"),
        expected(&[("binary_added", "Binary file 'binary_added' added.\n")])
    );
}

#[test]
fn diff_binary_deleted() {
    assert_eq!(
        local("binary", &["binary_deleted"]).expect("diff"),
        expected(&[("binary_deleted", "Binary file 'binary_deleted' deleted.\n")])
    );
}

#[test]
fn diff_binary_modified() {
    assert_eq!(
        local("binary", &["binary"]).expect("diff"),
        expected(&[("binary", "Binary file 'binary' has changed.\n")])
    );
}

#[cfg(feature = "test-support")]
mod remote {
    use obsr_osc_core::api::ApiClient;
    use obsr_osc_core::config::{Config, GeneralOptions};
    use obsr_osc_core::diff::{DiffSource, ServerDiff, ServerDiffFormat};
    use obsr_osc_core::remote::Remote;
    use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};

    use super::{ADDED, expected, fixture, fixture_root, fs};

    fn client(temp: &tempfile::TempDir, url: &str) -> ApiClient {
        let oscrc = temp.path().join("oscrc");
        fs::write(
            &oscrc,
            format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
        )
        .expect("write oscrc");
        let host = Config::load(Some(&oscrc), Some(url), &[], None)
            .expect("load oscrc")
            .active;
        ApiClient::secondary(host, temp.path().join("tokens")).expect("create API client")
    }

    fn get(package: &str, file: &str, response: &str) -> ScriptedStep {
        ScriptedStep::new(
            "GET",
            &format!("/source/osctest/{package}{file}?rev=3"),
            200,
            fs::read(fixture_root().join(response)).expect("read upstream HTTP fixture"),
        )
    }

    async fn compare(package: &str, steps: impl IntoIterator<Item = ScriptedStep>) -> Vec<u8> {
        let (temp, wc) = fixture(package);
        let server = ScriptedServer::start(steps).await;
        let uri = server.uri();
        let client = client(&temp, &uri);
        let url = uri.parse().expect("parse API URL");
        let remote = Remote::new(&client, &url).expect("configure API");
        let result = wc
            .remote_diff(&remote, "3", &GeneralOptions::default())
            .await;
        server.verify().expect("consume upstream request sequence");
        result.expect("working-copy comparison")
    }

    #[tokio::test]
    async fn diff_remote_no_change() {
        let package = "remote_simple_noadd";
        assert_eq!(
            compare(package, [get(package, "", "testDiffRemoteNoChange_files")]).await,
            b""
        );
    }

    #[tokio::test]
    async fn diff_remote_modified() {
        let package = "remote_simple";
        assert_eq!(
            compare(
                package,
                [
                    get(package, "", "testDiffRemoteModified_files"),
                    get(package, "/merge", "testDiffRemoteModified_merge"),
                ]
            )
            .await,
            expected(&[
                (
                    "merge",
                    "--- merge\t(revision 3)\n+++ merge\t(working copy)\n@@ -1,3 +1,4 @@\n Is it\n possible to\n merge this file?\n+I hope so...\n"
                ),
                ("toadd1", ADDED)
            ])
        );
    }

    #[tokio::test]
    async fn diff_remote_not_existing_local_added() {
        let package = "remote_simple";
        assert_eq!(
            compare(
                package,
                [get(package, "", "testDiffRemoteDeletedLocalAdded_files")]
            )
            .await,
            expected(&[("toadd1", ADDED)])
        );
    }

    #[tokio::test]
    async fn diff_remote_existing_local_not_existing() {
        let package = "remote_simple_noadd";
        assert_eq!(
            compare(
                package,
                [
                    get(package, "", "testDiffRemoteExistingLocalNotExisting_files"),
                    get(
                        package,
                        "/foobar",
                        "testDiffRemoteExistingLocalNotExisting_foobar"
                    ),
                    get(
                        package,
                        "/binary",
                        "testDiffRemoteExistingLocalNotExisting_binary"
                    ),
                ]
            )
            .await,
            expected(&[
                (
                    "foobar",
                    "--- foobar\t(revision 3)\n+++ foobar\t(working copy)\n@@ -1,2 +0,0 @@\n-foobar\n-barfoo\n"
                ),
                ("binary", "Binary file 'binary' deleted.\n"),
            ])
        );
    }

    #[tokio::test]
    async fn diff_remote_unchanged_local_modified() {
        let package = "remote_localmodified";
        assert_eq!(
            compare(
                package,
                [
                    get(package, "", "testDiffRemoteUnchangedLocalModified_files"),
                    get(
                        package,
                        "/nochange",
                        "testDiffRemoteUnchangedLocalModified_nochange"
                    ),
                    get(
                        package,
                        "/binary",
                        "testDiffRemoteUnchangedLocalModified_binary"
                    ),
                ]
            )
            .await,
            expected(&[
                (
                    "nochange",
                    "--- nochange\t(revision 3)\n+++ nochange\t(working copy)\n@@ -1 +1,2 @@\n This file didn't change.\n+oh it does\n"
                ),
                ("binary", "Binary file 'binary' has changed.\n"),
            ])
        );
    }

    #[tokio::test]
    async fn diff_remote_missing_local_existing() {
        let package = "remote_simple_noadd";
        assert_eq!(
            compare(
                package,
                [get(package, "", "testDiffRemoteMissingLocalExisting_files")]
            )
            .await,
            expected(&[(
                "foo",
                "--- foo\t(revision 0)\n+++ foo\t(working copy)\n@@ -0,0 +1,1 @@\n+This is a simple test.\n"
            )])
        );
    }

    #[tokio::test]
    async fn diff_remote_missing_local_deleted() {
        let package = "remote_localdelete";
        assert_eq!(
            compare(
                package,
                [get(package, "", "testDiffRemoteMissingLocalDeleted_files")]
            )
            .await,
            b""
        );
    }

    #[tokio::test]
    async fn server_diff_preserves_missing_package_diagnostic_bytes() {
        let temp = tempfile::tempdir().expect("create client sandbox");
        let server = ScriptedServer::start([ScriptedStep::new(
            "POST",
            "/source/P/p?cmd=diff&oproject=P&opackage=p&orev=1&rev=2&missingok=1&meta=1&filelimit=0&tarlimit=0&file%5B%5D=two&file%5B%5D=one",
            404,
            b"<status code='unknown_package'>\n <summary>package not found</summary>\n</status>",
        )])
        .await;
        let uri = server.uri();
        let client = client(&temp, &uri);
        let url = uri.parse().expect("parse API URL");
        let remote = Remote::new(&client, &url).expect("configure API");
        let old = DiffSource {
            project: "P",
            package: "p",
            revision: Some("1"),
        };
        let result = remote
            .server_diff(ServerDiff {
                old,
                new: DiffSource {
                    revision: Some("2"),
                    ..old
                },
                expand: false,
                format: ServerDiffFormat::Plain,
                missing_ok: true,
                meta: true,
                file_limit: Some(0),
                tar_limit: Some(0),
                files: &["two", "one"],
            })
            .await;
        server.verify().expect("consume POST");
        assert_eq!(
            result.expect("404 tolerated").as_ref(),
            b"# diff failed: <status code='unknown_package'>\n <summary>package not found</summary>\n</status>"
        );
    }
}
