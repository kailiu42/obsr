use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File, FileTimes};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::wc::changes::{AddFile, ChangeMode, RemoveFile, RemovePackage};
use obsr_osc_core::wc::state::Excluded;
use obsr_osc_core::wc::{FileState, PackageWc, ProjectWc, WcError};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn copy_tree(source: &Path, target: &Path) -> std::io::Result<()> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = target.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn fixture(group: &str, path: &str) -> Result<TempDir, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/upstream-wc")
        .join(group)
        .join("osctest")
        .join(path);
    copy_tree(&source, dir.path())?;
    Ok(dir)
}

fn status_map<const N: usize>(entries: [(&str, FileState); N]) -> BTreeMap<String, FileState> {
    entries
        .into_iter()
        .map(|(name, status)| (name.to_owned(), status))
        .collect()
}

#[test]
fn package_status_matches_upstream_fixture_and_filters_selected_files() -> TestResult {
    use FileState::*;

    let dir = fixture("project_package_status_fixtures", "simple")?;
    let package = PackageWc::open(dir.path())?;
    let options = GeneralOptions::default();
    assert_eq!(
        package.statuses(&options)?,
        status_map([
            ("add", Added),
            ("exists", Unversioned),
            ("foo", Deleted),
            ("merge", Missing),
            ("missing", Replaced),
            ("missing_added", Missing),
            ("nochange", Modified),
            ("skipped", Skipped),
            ("test", Unchanged),
        ])
    );
    assert_eq!(
        package.get_status(
            None,
            &options,
            Excluded::Hide,
            &[Missing, Skipped, Unchanged, Modified, Replaced]
        )?,
        status_map([("add", Added), ("exists", Unversioned), ("foo", Deleted)])
    );
    for (file, state) in [
        ("test", Unchanged),
        ("missing_added", Missing),
        ("foo", Deleted),
    ] {
        let (selected, name) = PackageWc::discover(&dir.path().join(file))?;
        assert_eq!(name.as_deref(), Some(file));
        assert_eq!(
            selected.get_status(name.as_deref(), &options, Excluded::Hide, &[])?,
            status_map([(file, state)])
        );
    }
    assert!(matches!(
        package.get_status(Some("doesnotexist"), &options, Excluded::Show, &[]),
        Err(WcError::Unversioned(name)) if name == "doesnotexist"
    ));
    Ok(())
}

#[test]
fn package_status_uses_globs_and_conflict_precedence() -> TestResult {
    use FileState::*;

    let options = GeneralOptions::default();
    let dir = fixture("project_package_status_fixtures", "excluded")?;
    let package = PackageWc::open(dir.path())?;
    assert_eq!(
        package.get_status(None, &options, Excluded::Hide, &[Unchanged])?,
        status_map([("exists", Unversioned), ("modified", Modified)])
    );
    assert_eq!(
        package.get_status(None, &options, Excluded::Show, &[])?,
        status_map([
            ("_linkerror", Unversioned),
            ("exists", Unversioned),
            ("foo.orig", Unversioned),
            ("modified", Modified),
            ("test", Unchanged),
        ])
    );
    assert_eq!(
        package.get_status(Some("foo.orig"), &options, Excluded::Hide, &[])?,
        status_map([("foo.orig", Unversioned)])
    );

    let dir = fixture("project_package_status_fixtures", "conflict")?;
    let package = PackageWc::open(dir.path())?;
    assert_eq!(
        package.statuses(&options)?,
        status_map([
            ("conflict", Conflict),
            ("exists", Unversioned),
            ("test", Unchanged)
        ])
    );
    fs::remove_file(dir.path().join("conflict"))?;
    assert_eq!(package.status("conflict", &options)?, Conflict);
    package
        .store
        .set_to_be_deleted(Some(&["conflict".to_owned()]))?;
    assert_eq!(package.status("conflict", &options)?, Deleted);
    Ok(())
}

#[test]
fn mtime_heuristic_checks_content_when_mtime_differs() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "simple")?;
    let package = PackageWc::open(dir.path())?;
    let mut options = GeneralOptions::default();
    options.status_mtime_heuristic = true;
    let file = File::options()
        .write(true)
        .open(dir.path().join("nochange"))?;
    let pristine_time = UNIX_EPOCH + Duration::from_secs(1_282_047_303);
    file.set_times(FileTimes::new().set_modified(pristine_time))?;
    assert_eq!(package.status("nochange", &options)?, FileState::Unchanged);
    options.status_mtime_heuristic = false;
    assert_eq!(package.status("nochange", &options)?, FileState::Modified);
    options.status_mtime_heuristic = true;
    file.set_times(FileTimes::new().set_modified(pristine_time + Duration::from_secs(1)))?;
    assert_eq!(package.status("nochange", &options)?, FileState::Modified);
    Ok(())
}

#[test]
fn a_missing_pristine_file_requires_repair_but_an_update_can_resume() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "simple")?;
    let package = PackageWc::open(dir.path())?;
    package.store.sources_delete_file("merge")?;
    assert!(matches!(
        PackageWc::open(dir.path()),
        Err(WcError::Inconsistent { entries, .. }) if entries == ["merge"]
    ));
    package
        .store
        .write_file("_in_update/_files", Some(&package.store.files_raw()?))?;
    PackageWc::open(dir.path())?;
    Ok(())
}

#[test]
fn invalid_server_name_is_rejected_during_open() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "added")?;
    let package = PackageWc::open(dir.path())?;
    package
        .store
        .set_files_raw(br#"<directory><entry name=".invalid" /></directory>"#)?;
    assert!(matches!(
        PackageWc::open(dir.path()),
        Err(WcError::Invalid(message)) if message.contains(".invalid")
    ));
    Ok(())
}

#[test]
fn project_status_matches_upstream_tracking() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "")?;
    let project = ProjectWc::open(dir.path())?;
    let mut options = GeneralOptions::default();
    options.do_package_tracking = true;
    let expected = [
        ("added", 'A'),
        ("added_deleted", '!'),
        ("conflict", ' '),
        ("deleted", 'D'),
        ("deleted_deleted", 'D'),
        ("excluded", '?'),
        ("missing", '!'),
        ("simple", ' '),
    ];
    assert_eq!(
        project.statuses(&options)?,
        expected
            .into_iter()
            .map(|(name, status)| (name.to_owned(), status))
            .collect()
    );
    for (name, status) in expected {
        assert_eq!(project.status(name, &options)?, status, "{name}");
    }
    assert!(matches!(
        project.status("doesnotexist", &options),
        Err(WcError::Unversioned(name)) if name == "doesnotexist"
    ));
    options.do_package_tracking = false;
    assert!(project.statuses(&options)?.is_empty());
    Ok(())
}

#[test]
fn adding_new_existing_missing_and_replaced_files() -> TestResult {
    let dir = fixture("addfile_fixtures", "simple")?;
    let package = PackageWc::open(dir.path())?;
    let options = GeneralOptions::default();
    let add = |name| package.add_file(name, &options, ChangeMode::Normal);
    assert_eq!(add("merge")?, AddFile::AlreadyTracked);
    assert!(matches!(add("doesnotexist"), Err(WcError::Invalid(_))));
    assert!(!package.store.exists("_to_be_added")?);
    assert_eq!(add("toadd1")?, AddFile::Scheduled);
    assert_eq!(add("toadd1")?, AddFile::AlreadyTracked);
    assert_eq!(add("toadd2")?, AddFile::Scheduled);
    assert!(!package.store.sources_is_file("toadd1")?);
    assert!(!package.store.sources_is_file("toadd2")?);
    assert_eq!(package.status("toadd1", &options)?, FileState::Added);
    assert_eq!(package.status("toadd2", &options)?, FileState::Added);
    assert_eq!(
        package.store.read_file("_to_be_added")?.as_deref(),
        Some(&b"toadd1\ntoadd2\n"[..])
    );

    fs::write(dir.path().join("foo"), b"replaced file\n")?;
    assert_eq!(add("foo")?, AddFile::Scheduled);
    assert_eq!(package.status("foo", &options)?, FileState::Replaced);
    assert_ne!(
        fs::read(package.store.sources_get_path("foo")?)?.as_slice(),
        b"replaced file\n"
    );
    assert!(!package.store.exists("_to_be_deleted")?);
    assert_eq!(
        package.store.read_file("_to_be_added")?.as_deref(),
        Some(&b"toadd1\ntoadd2\nfoo\n"[..])
    );
    Ok(())
}

#[test]
fn force_can_add_a_file_matched_by_ignore_glob() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "excluded")?;
    let package = PackageWc::open(dir.path())?;
    let options = GeneralOptions::default();
    assert_eq!(
        package.add_file("foo.orig", &options, ChangeMode::Normal)?,
        AddFile::Excluded
    );
    assert!(!package.store.exists("_to_be_added")?);
    assert_eq!(
        package.add_file("foo.orig", &options, ChangeMode::Force)?,
        AddFile::Scheduled
    );
    assert_eq!(package.status("foo.orig", &options)?, FileState::Added);
    Ok(())
}

#[test]
fn deletion_matrix_preserves_protected_files_unless_forced() -> TestResult {
    use FileState::*;

    let cases = [
        (
            "simple",
            "nochange",
            Modified,
            Some(Deleted),
            &["toadd1"][..],
            &["nochange"][..],
            true,
        ),
        (
            "simple",
            "toadd2",
            Unversioned,
            None,
            &["toadd1"][..],
            &[][..],
            false,
        ),
        ("simple", "toadd1", Added, None, &[][..], &[][..], false),
        (
            "replace",
            "merge",
            Replaced,
            Some(Deleted),
            &["toadd1"][..],
            &["merge"][..],
            true,
        ),
        (
            "conflict",
            "foo",
            Conflict,
            Some(Deleted),
            &["toadd1"][..],
            &["foo"][..],
            true,
        ),
    ];
    let options = GeneralOptions::default();
    for (which, name, before, after, added, deleted, pristine) in cases {
        let dir = fixture("deletefile_fixtures", which)?;
        let package = PackageWc::open(dir.path())?;
        let path = dir.path().join(name);
        assert_eq!(
            package.remove_file(name, &options, ChangeMode::Normal)?,
            RemoveFile::Refused(before)
        );
        assert!(path.exists(), "normal removal of {name}");
        assert_eq!(package.status(name, &options)?, before);
        assert!(!package.store.exists("_to_be_deleted")?);
        assert_eq!(
            package.remove_file(name, &options, ChangeMode::Force)?,
            RemoveFile::Removed(before)
        );
        assert!(!path.exists(), "forced removal of {name}");
        if let Some(after) = after {
            assert_eq!(package.status(name, &options)?, after);
        } else {
            assert!(matches!(
                package.status(name, &options),
                Err(WcError::Unversioned(_))
            ));
        }
        assert_eq!(package.store.to_be_added()?.as_slice(), added);
        assert_eq!(package.store.to_be_deleted()?.as_slice(), deleted);
        assert_eq!(package.store.sources_is_file(name)?, pristine);
        if before == Conflict {
            assert!(!package.store.exists("_in_conflict")?);
            assert!(dir.path().join("foo.mine").exists());
            assert!(dir.path().join("foo.r2").exists());
        }
    }
    Ok(())
}

#[test]
fn deletion_tracks_multiple_files_but_not_skipped_or_new_missing_files() -> TestResult {
    use FileState::*;

    let options = GeneralOptions::default();
    let dir = fixture("deletefile_fixtures", "simple")?;
    let package = PackageWc::open(dir.path())?;
    let rm = |name| package.remove_file(name, &options, ChangeMode::Normal);
    assert_eq!(rm("skipped")?, RemoveFile::Refused(Skipped));
    assert_eq!(rm("skipped_exists")?, RemoveFile::Removed(Skipped));
    assert!(!dir.path().join("skipped_exists").exists());
    assert!(!package.store.exists("_to_be_deleted")?);
    for name in ["foo", "merge"] {
        assert_eq!(rm(name)?, RemoveFile::Removed(Unchanged));
        assert!(!dir.path().join(name).exists());
        assert_eq!(package.status(name, &options)?, Deleted);
        assert!(package.store.sources_is_file(name)?);
    }
    assert_eq!(
        package.store.read_file("_to_be_deleted")?.as_deref(),
        Some(&b"foo\nmerge\n"[..])
    );
    assert_eq!(rm("foo")?, RemoveFile::Removed(Deleted));
    assert_eq!(package.store.to_be_deleted()?, ["foo", "merge"]);

    let dir = fixture("deletefile_fixtures", "delete")?;
    let package = PackageWc::open(dir.path())?;
    assert_eq!(
        package.remove_file("toadd1", &options, ChangeMode::Normal)?,
        RemoveFile::Removed(Missing)
    );
    assert!(!package.store.exists("_to_be_added")?);
    assert_eq!(package.store.to_be_deleted()?, ["foo"]);
    Ok(())
}

#[test]
fn project_removal_retains_modified_sources_and_cancels_uncommitted_packages() -> TestResult {
    let dir = fixture("project_package_status_fixtures", "")?;
    let project = ProjectWc::open(dir.path())?;
    let mut options = GeneralOptions::default();
    options.do_package_tracking = true;
    let root = dir.path().join("simple");
    let package = PackageWc::open(&root)?;
    assert_eq!(
        project.remove_package(&package, &options, ChangeMode::Normal)?,
        RemovePackage::Modified
    );
    assert!(root.join("test").exists());
    assert!(root.join("nochange").exists());
    let RemovePackage::Scheduled(files) =
        project.remove_package(&package, &options, ChangeMode::Force)?
    else {
        panic!("expected tracked package to be scheduled for removal");
    };
    assert_eq!(files, ["foo", "merge", "missing", "test", "skipped"]);
    assert!(root.join("nochange").exists());
    assert!(root.join("add").exists());
    assert!(root.join("exists").exists());
    assert!(!root.join("test").exists());
    assert_eq!(project.status("simple", &options)?, 'D');

    let added = dir.path().join("added");
    let package = PackageWc::open(&added)?;
    assert_eq!(
        project.remove_package(&package, &options, ChangeMode::Normal)?,
        RemovePackage::Modified
    );
    assert_eq!(
        project.remove_package(&package, &options, ChangeMode::Force)?,
        RemovePackage::Discarded
    );
    assert!(!added.exists());
    assert!(matches!(
        project.status("added", &options),
        Err(WcError::Unversioned(_))
    ));
    assert!(project.remove_missing_package("added_deleted")?);
    assert!(project.remove_missing_package("missing")?);
    assert!(!project.remove_missing_package("doesnotexist")?);
    assert_eq!(project.status("missing", &options)?, 'D');
    Ok(())
}
