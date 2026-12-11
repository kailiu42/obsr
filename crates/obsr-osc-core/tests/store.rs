use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_osc_core::store::{BuildRepository, BuildRoot, Metadata, Store, StoreError, StoreKind};

type TestResult = Result<(), Box<dyn Error>>;

fn create_store(path: &Path, kind: StoreKind) -> Result<Store, StoreError> {
    let store = Store::open_unchecked(path)?;
    store.set_project(Some("project name"))?;
    if kind == StoreKind::Package {
        store.set_package(Some("package name"))?;
    }
    store.set_apiurl(Some("http://localhost"))?;
    store.write_string("_osclib_version", Some("2.0"))?;
    Store::open(path)
}

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/store")
        .join(kind)
        .join(name)
}

fn copy_tree(from: &Path, into: &Path) -> io::Result<()> {
    fs::create_dir_all(into)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = into.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn snapshot(root: &Path) -> io::Result<BTreeMap<PathBuf, Vec<u8>>> {
    fn visit(root: &Path, path: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) -> io::Result<()> {
        for entry in fs::read_dir(root.join(path))? {
            let entry = entry?;
            let key = path.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                visit(root, &key, files)?;
            } else {
                files.insert(key, fs::read(entry.path())?);
            }
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    visit(root, Path::new(""), &mut files)?;
    Ok(files)
}

#[test]
fn primitives_follow_osc_text_formats() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    let mut names = store.entries()?;
    names.sort_unstable();
    assert_eq!(
        names,
        ["_apiurl", "_osclib_version", "_package", "_project"].map(OsString::from)
    );
    assert_eq!(store.project()?.as_deref(), Some("project name"));
    assert_eq!(store.package()?.as_deref(), Some("package name"));

    store.write_file("_in_update/_file", Some(b"\n\nline1\nline2\0"))?;
    assert_eq!(
        store.read_file("_in_update/_file")?.as_deref(),
        Some(b"\n\nline1\nline2\0".as_slice())
    );
    assert!(!store.entries()?.contains(&OsString::from("_in_update")));
    store.write_file("_in_update/_file", None)?;
    assert!(!store.exists("_in_update/_file")?);

    store.write_string("_string", Some("  first line  \nsecond line"))?;
    assert_eq!(
        fs::read(store.path("_string")?)?,
        b"  first line  \nsecond line\n"
    );
    assert_eq!(store.read_string("_string")?.as_deref(), Some("first line"));
    store.write_string("_string", None)?;
    assert_eq!(store.read_string("_string")?, None);

    let list = ["one", " two ", ""];
    store.write_list("_list", Some(&list))?;
    assert_eq!(fs::read(store.path("_list")?)?, b"one\n two \n\n");
    assert_eq!(
        store.read_list("_list")?.as_deref(),
        Some(list.map(String::from).as_slice())
    );
    store.write_file("_list", Some(b"one\r\n two \r\r"))?;
    assert_eq!(
        store.read_list("_list")?.as_deref(),
        Some(list.map(String::from).as_slice())
    );
    store.write_list::<&str>("_list", None)?;
    assert_eq!(store.read_list("_list")?, None);

    store.set_size_limit(Some(123))?;
    assert_eq!(fs::read(store.path("_size_limit")?)?, b"123\n");
    assert_eq!(store.size_limit()?, Some(123));
    store.write_string("_size_limit", Some("+123"))?;
    assert_eq!(store.size_limit()?, None);
    store.set_size_limit(None)?;
    assert!(!store.exists("_size_limit")?);
    Ok(())
}

#[test]
fn writes_replace_staging_files_and_clean_up_after_rename_failure() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Project)?;
    fs::write(store.path("_apiurl.new")?, "abandoned write")?;
    store.set_apiurl(Some("https://example.com////"))?;
    assert_eq!(fs::read(store.path("_apiurl")?)?, b"https://example.com\n");
    assert!(!store.exists("_apiurl.new")?);
    store.write_string("_apiurl", Some(" https://example.com/ \nignored"))?;
    assert_eq!(store.apiurl()?.as_deref(), Some("https://example.com"));

    fs::create_dir(store.path("_blocked")?)?;
    fs::write(store.path("_blocked/keep")?, b"existing")?;
    assert!(store.write_string("_blocked", Some("new value")).is_err());
    assert!(!store.exists("_blocked.new")?);
    assert_eq!(fs::read(store.path("_blocked/keep")?)?, b"existing");
    Ok(())
}

#[test]
fn working_copy_apiurl_lookup_chooses_nearest_without_migration() -> TestResult {
    let temp = tempfile::tempdir()?;
    let project = create_store(temp.path(), StoreKind::Project)?;
    project.set_apiurl(Some("https://project.example"))?;
    let package = create_store(&temp.path().join("plain/pkg"), StoreKind::Package)?;
    package.set_apiurl(Some("https://package.example///"))?;
    package.write_string("_osclib_version", Some("1.0"))?;
    let child = package.root().join("nested/file");
    fs::create_dir_all(child.parent().ok_or("missing file parent")?)?;
    fs::write(&child, b"source")?;
    let before = snapshot(&package.root().join(".osc"))?;
    assert_eq!(
        Store::find_apiurl(&child)?.as_deref(),
        Some("https://package.example")
    );
    assert_eq!(snapshot(&package.root().join(".osc"))?, before);
    assert!(!package.path("sources")?.exists());

    assert_eq!(
        Store::find_apiurl(&package.root().join(".."))?.as_deref(),
        Some("https://project.example")
    );
    package.set_apiurl(None)?;
    assert_eq!(
        Store::find_apiurl(&child)?,
        None,
        "no fallback past the nearest checkout"
    );
    package.set_project(None)?;
    assert_eq!(
        Store::find_apiurl(&child)?.as_deref(),
        Some("https://project.example")
    );
    Ok(())
}

#[test]
fn sources_access_uses_plain_names_and_rejects_non_files() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    assert!(store.sources_list_files()?.is_empty());
    for name in ["", "..", "/", "dir/source", "./source", "source/"] {
        assert!(matches!(
            store.sources_get_path(name),
            Err(StoreError::InvalidPath { .. })
        ));
    }
    assert!(!store.path("sources")?.exists());
    let source = store.sources_get_path("_service:foo")?;
    assert_eq!(source, temp.path().join(".osc/sources/_service:foo"));
    fs::write(&source, [0, 255])?;
    assert!(store.sources_is_file("_service:foo")?);
    assert_eq!(
        store.sources_list_files()?,
        [OsString::from("_service:foo")]
    );
    fs::create_dir(store.sources_get_path("unexpected-directory")?)?;
    assert!(matches!(
        store.sources_list_files(),
        Err(StoreError::InconsistentSources { entries, .. }) if entries == ["unexpected-directory"]
    ));
    store.sources_delete_file("_service:foo")?;
    store.sources_delete_file("_service:foo")?;
    assert!(!source.exists());
    Ok(())
}

#[test]
fn package_bookkeeping_matches_osc() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    assert!(store.to_be_added()?.is_empty());
    let files = ["foo", "bar", "baz"].map(String::from);
    store.set_to_be_added(Some(&files))?;
    store.set_to_be_deleted(Some(&files[1..]))?;
    store.set_in_conflict(Some(&files[..1]))?;
    assert_eq!(fs::read(store.path("_to_be_added")?)?, b"foo\nbar\nbaz\n");
    assert_eq!(fs::read(store.path("_to_be_deleted")?)?, b"bar\nbaz\n");
    assert_eq!(fs::read(store.path("_in_conflict")?)?, b"foo\n");
    let reopened = Store::open(temp.path())?;
    assert_eq!(reopened.to_be_added()?, files);
    assert_eq!(reopened.to_be_deleted()?, files[1..]);
    assert_eq!(reopened.in_conflict()?, files[..1]);
    store.set_to_be_added(None)?;
    store.set_to_be_deleted(None)?;
    store.set_in_conflict(None)?;
    assert!(store.to_be_added()?.is_empty());
    assert!(!store.exists("_to_be_deleted")?);
    assert!(!store.exists("_in_conflict")?);

    store.set_scmurl(Some("https://example.com/project.git"))?;
    assert_eq!(
        reopened.scmurl()?.as_deref(),
        Some("https://example.com/project.git")
    );
    assert_eq!(
        fs::read(store.path("_scm")?)?,
        b"https://example.com/project.git\n"
    );
    assert!(reopened.files().is_err());
    Ok(())
}

#[test]
fn build_metadata_and_cached_meta_match_osc() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    assert_eq!(store.last_buildroot()?, None);
    let build = BuildRoot {
        repo: "repo".into(),
        arch: "arch".into(),
        vm_type: Some("kvm".into()),
    };
    store.set_last_buildroot(Some(&build))?;
    assert_eq!(
        fs::read(store.path("_last_buildroot")?)?,
        b"repo\narch\nkvm\n"
    );
    assert_eq!(store.last_buildroot()?, Some(build));
    let build = BuildRoot {
        repo: "repo".into(),
        arch: "arch".into(),
        vm_type: None,
    };
    store.set_last_buildroot(Some(&build))?;
    assert_eq!(fs::read(store.path("_last_buildroot")?)?, b"repo\narch\n\n");
    store.write_file("_last_buildroot", Some(b"repo\narch\nNone\n"))?;
    assert_eq!(store.last_buildroot()?, Some(build));
    store.write_file("_last_buildroot", Some(b"repo\narch\n"))?;
    assert!(matches!(
        store.last_buildroot(),
        Err(StoreError::InvalidMetadata { .. })
    ));

    let repos = [BuildRepository {
        name: "standard".into(),
        arch: "x86_64".into(),
    }];
    store.set_build_repositories(Some(&repos))?;
    assert_eq!(
        fs::read(store.path("_build_repositories")?)?,
        b"standard x86_64\n"
    );
    assert_eq!(
        store.build_repositories()?.as_deref(),
        Some(repos.as_slice())
    );

    let meta = br#"<package name="test-pkgA" project="projectA">
  <title>title</title>
  <description>desc</description>
  <releasename>name</releasename>
  <build>
    <enable repository="repo1"/>
    <enable repository="repo2"/>
  </build>
</package>"#;
    store.set_metadata_raw(Some(meta))?;
    let Some(Metadata::Package(meta)) = store.metadata()? else {
        return Err("expected package metadata".into());
    };
    assert_eq!(
        meta.name.as_ref().map(|name| name.as_str()),
        Some("test-pkgA")
    );
    assert_eq!(meta.children.len(), 4);
    store.mark_meta_mode()?;
    store.mark_frozen_link()?;
    assert_eq!(fs::read(store.path("_meta_mode")?)?, b"\n");
    assert_eq!(fs::read(store.path("_frozenlink")?)?, b"\n");
    store.unmark_meta_mode()?;
    store.unmark_frozen_link()?;
    assert!(!store.meta_mode()?);
    assert!(!store.frozen_link()?);
    Ok(())
}

#[test]
fn store_keeps_raw_directory_xml_and_interprets_skipped_by_presence() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    let from_upstream = fs::read(fixture("upstream", "commit").join("_files"))?;
    store.set_files_raw(&from_upstream)?;
    assert_eq!(store.files_raw()?, from_upstream);
    assert!(
        store
            .files()?
            .items
            .iter()
            .any(|item| matches!(item, DirectoryItem::LinkInfo(_)))
    );

    let listing = br#"<?xml version='1.0'?>
<directory future="kept">
 <extra name="kept" />
 <entry name='a"b' skipped='false' size='1' mtime='2' />
 <entry name='b' skipped='' size='1' mtime='2'></entry>
 <entry name='c' size='1' mtime='2' />
</directory>
"#;
    store.set_files_raw(listing)?;
    let typed = store.files()?;
    let entries: Vec<_> = typed
        .items
        .iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => Some((entry.name.as_deref(), entry.skipped)),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries,
        [
            (Some("a\"b"), Some(true)),
            (Some("b"), Some(true)),
            (Some("c"), None)
        ]
    );
    assert_eq!(store.files_raw()?, listing);
    assert!(store.set_files_raw(b"<project/>").is_err());
    assert!(store.set_files_raw(b"<directory/><directory/>").is_err());
    assert_eq!(store.files_raw()?, listing);
    Ok(())
}

#[test]
fn locally_generated_file_list_is_sorted_and_uses_osc_xml_format() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Package)?;
    let foo = DirectoryEntry {
        name: Some("foo".into()),
        md5: Some("aabbccaabbccaabbccaabbccaabbcc00".try_into()?),
        size: Some(1),
        mtime: Some(2),
        ..DirectoryEntry::default()
    };
    let bar = DirectoryEntry {
        name: Some("bar".into()),
        md5: Some("ddeeffddeeffddeeffddeeffddeeff00".try_into()?),
        size: Some(3),
        mtime: Some(4),
        skipped: Some(false),
        ..DirectoryEntry::default()
    };
    store.set_files(vec![foo, bar])?;
    assert_eq!(
        store.files_raw()?,
        b"<directory>\n  <entry name=\"bar\" md5=\"ddeeffddeeffddeeffddeeffddeeff00\" size=\"3\" mtime=\"4\" skipped=\"true\" />\n  <entry name=\"foo\" md5=\"aabbccaabbccaabbccaabbccaabbcc00\" size=\"1\" mtime=\"2\" />\n</directory>"
    );
    Ok(())
}

#[test]
fn project_package_tracking_preserves_blank_and_nonblank_states() -> TestResult {
    let temp = tempfile::tempdir()?;
    let store = create_store(temp.path(), StoreKind::Project)?;
    assert_eq!(store.kind()?, Some(StoreKind::Project));
    assert!(store.to_be_added().is_err());
    assert_eq!(store.packages()?, None);
    let upstream = fs::read(fixture("upstream", "project").join("_packages"))?;
    store.write_xml("_packages", "project", Some(&upstream))?;
    let Some(packages) = store.packages()? else {
        return Err("expected local package tracking".into());
    };
    let states: Vec<_> = packages
        .packages
        .iter()
        .map(|pkg| (pkg.name.as_str(), pkg.state.as_str()))
        .collect();
    assert_eq!(
        states,
        [
            ("conflict", " "),
            ("simple", " "),
            ("added", "A"),
            ("deleted", "D"),
            ("missing", "!"),
            ("added_deleted", "A"),
            ("deleted_deleted", "D"),
        ]
    );
    store.set_packages(Some(&packages))?;
    assert_eq!(fs::read(store.path("_packages")?)?, upstream);
    Ok(())
}

#[test]
fn migrates_legacy_working_copies_to_pinned_osc_goldens() -> TestResult {
    for name in [
        "commit",
        "update",
        "deletefile",
        "difffile",
        "repairwc",
        "project",
        "collision",
        "legacy",
        "project-no-version",
        "scm",
    ] {
        let temp = tempfile::tempdir()?;
        let osc_dir = temp.path().join(".osc");
        copy_tree(&fixture("upstream", name), &osc_dir)?;
        let store = Store::open(temp.path())?;
        let expected = snapshot(&fixture("v2", name))?;
        assert_eq!(snapshot(&osc_dir)?, expected, "migration of {name}");
        assert!(
            osc_dir.join("sources").is_dir(),
            "no sources directory in {name}"
        );
        assert_eq!(store.osclib_version()?.as_deref(), Some("2.0"));
        Store::open(temp.path())?;
        assert_eq!(snapshot(&osc_dir)?, expected, "reopening {name}");
    }
    Ok(())
}

#[test]
fn unsupported_version_is_never_modified_and_missing_package_version_is_not_assumed() -> TestResult
{
    let temp = tempfile::tempdir()?;
    let osc_dir = temp.path().join(".osc");
    copy_tree(&fixture("upstream", "commit"), &osc_dir)?;
    fs::write(osc_dir.join("_osclib_version"), b"  9.2\n")?;
    let before = snapshot(&osc_dir)?;
    assert!(matches!(
        Store::open(temp.path()),
        Err(StoreError::WorkingCopyWrongVersion { version, .. }) if version == "9.2"
    ));
    assert_eq!(snapshot(&osc_dir)?, before);
    assert!(!osc_dir.join("sources").exists());

    fs::remove_file(osc_dir.join("_osclib_version"))?;
    assert!(matches!(
        Store::open(temp.path()),
        Err(StoreError::NoWorkingCopy { .. })
    ));
    assert!(!osc_dir.join("_osclib_version").exists());
    assert!(!osc_dir.join("sources").exists());
    Ok(())
}
