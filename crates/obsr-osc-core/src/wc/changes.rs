//! Scheduling local package and file additions and deletions.

use std::fs;
use std::io;
use std::path::Path;

use obsr_model::types::PackageName;
use url::Url;

use super::checkout::{CheckoutOptions, init_package};
use super::files_xml::set_packages;
use super::state::{PackageState, is_excluded, local_entry_name};
use super::{FileState, PackageWc, ProjectWc, WcError, validate_local_name};
use crate::config::GeneralOptions;
use crate::store::TrackedPackage;

/// Whether to override ignore patterns for additions or local changes for removals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeMode {
    /// Apply the normal working-copy checks.
    Normal,
    /// Explicitly override the corresponding safety check.
    Force,
}

/// Observable result of selecting one file for addition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddFile {
    /// The file was added to the pending list.
    Scheduled,
    /// The file is already versioned or scheduled for addition.
    AlreadyTracked,
    /// The file matched an ignore pattern and wasn't forced.
    Excluded,
    /// The file is tracked by the server but intentionally omitted from the checkout.
    Skipped,
}

/// Whether a file was removed, with its state before removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveFile {
    /// The local file was removed or an absent tracked file was scheduled for deletion.
    Removed(FileState),
    /// The file was not removed in the current mode.
    Refused(FileState),
}

impl PackageWc {
    /// Schedules a working file for addition without changing its pristine source.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is missing or local bookkeeping fails.
    pub fn add_file(
        &self,
        name: &str,
        options: &GeneralOptions,
        mode: ChangeMode,
    ) -> Result<AddFile, WcError> {
        validate_local_name(name)?;
        if !self.store.root().join(name).try_exists()? {
            return Err(WcError::Invalid(format!(
                "error: file '{name}' does not exist"
            )));
        }
        let mut state = PackageState::load(&self.store)?;
        let entry = state.entry(name);
        if entry
            .metadata
            .is_some_and(|metadata| metadata.skipped.is_some())
        {
            return Ok(AddFile::Skipped);
        }
        if mode == ChangeMode::Normal && is_excluded(name, options) {
            return Ok(AddFile::Excluded);
        }
        if entry.deleted {
            remove_name(&mut state.deleted, name);
            self.store.set_to_be_deleted(nonempty(&state.deleted))?;
        } else if entry.added || entry.metadata.is_some() {
            return Ok(AddFile::AlreadyTracked);
        }
        state.added.push(name.to_owned());
        self.store.set_to_be_added(Some(&state.added))?;
        Ok(AddFile::Scheduled)
    }

    /// Removes a working file according to its status and schedules a repository deletion.
    ///
    /// Conflict artifacts are not removed by this method. A command that resolves the
    /// conflict before removing a file should call [`Self::clear_conflict`] first.
    ///
    /// # Errors
    ///
    /// Returns an error if the working copy or file cannot be inspected or changed.
    pub fn remove_file(
        &self,
        name: &str,
        options: &GeneralOptions,
        mode: ChangeMode,
    ) -> Result<RemoveFile, WcError> {
        validate_local_name(name)?;
        let mut state = PackageState::load(&self.store)?;
        let entry = state.entry(name);
        let was_added = entry.added;
        let state_before = match entry.status(&self.store, name, options) {
            Err(WcError::Io(_)) if mode == ChangeMode::Force => FileState::Unversioned,
            result => result?,
        };
        if mode == ChangeMode::Normal
            && matches!(
                state_before,
                FileState::Unversioned
                    | FileState::Added
                    | FileState::Modified
                    | FileState::Replaced
                    | FileState::Conflict
            )
        {
            return Ok(RemoveFile::Refused(state_before));
        }

        let path = self.store.root().join(name);
        if state_before == FileState::Skipped {
            let existed = path.try_exists()?;
            remove_local_file(&path)?;
            return Ok(if existed {
                RemoveFile::Removed(state_before)
            } else {
                RemoveFile::Refused(state_before)
            });
        }
        remove_local_file(&path)?;

        let missing_addition = state_before == FileState::Missing && was_added;
        if matches!(state_before, FileState::Added | FileState::Replaced) || missing_addition {
            remove_name(&mut state.added, name);
            self.store.set_to_be_added(nonempty(&state.added))?;
        } else if state_before == FileState::Conflict {
            remove_name(&mut state.conflicts, name);
            self.store.set_in_conflict(nonempty(&state.conflicts))?;
        }
        if !matches!(state_before, FileState::Added | FileState::Unversioned) && !missing_addition {
            if !state.deleted.iter().any(|item| item == name) {
                state.deleted.push(name.to_owned());
            }
            self.store.set_to_be_deleted(Some(&state.deleted))?;
        }
        Ok(RemoveFile::Removed(state_before))
    }

    /// Clears a file's recorded conflict and removes its corresponding merge artifacts.
    ///
    /// # Errors
    ///
    /// Returns an error if the conflict list cannot be read or changed.
    pub fn clear_conflict(&self, name: &str) -> Result<(), WcError> {
        validate_local_name(name)?;
        let mut conflicts = self.store.in_conflict()?;
        if remove_name(&mut conflicts, name) {
            let root = self.store.root();
            if fs::remove_file(root.join(format!("{name}.mine"))).is_ok()
                && fs::remove_file(root.join(format!("{name}.new"))).is_ok()
                && (self.store.exists("_linkrepair")? || self.store.exists("_pulled")?)
            {
                let _ = fs::remove_file(root.join(format!("{name}.old")));
            }
            self.store.set_in_conflict(nonempty(&conflicts))?;
        }
        Ok(())
    }
}

/// Direct contents that were processed when a new package was initialized.
#[derive(Debug, PartialEq, Eq)]
pub struct AddedPackage {
    /// Working files scheduled for addition.
    pub files: Vec<String>,
    /// Subdirectories left in the working copy but not scheduled for addition.
    pub directories: Vec<String>,
}

/// Observable result of selecting a checked-out package for removal.
#[derive(Debug, PartialEq, Eq)]
pub enum RemovePackage {
    /// A previously added package's entire checkout was removed.
    Discarded,
    /// The package and these files were scheduled for deletion.
    Scheduled(Vec<String>),
    /// Local changes require `--force`.
    Modified,
    /// The package was never tracked by this project.
    Untracked,
    /// The package's recorded state does not support deletion.
    Unsupported,
}

impl ProjectWc {
    /// Initializes a new package from an existing directory, adding its nonexcluded files.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is excluded, already tracked, or cannot be initialized.
    pub fn add_package(
        &self,
        name: &str,
        options: &GeneralOptions,
    ) -> Result<AddedPackage, WcError> {
        if is_excluded(name, options) {
            return Err(WcError::Invalid(format!(
                "invalid package name: '{name}' (see 'exclude_glob' config option)"
            )));
        }
        let name =
            PackageName::try_from(name).map_err(|error| WcError::Invalid(error.to_string()))?;
        let name = name.as_str();
        let mut packages = self.tracked_packages()?;
        let existing = packages.packages.iter_mut().find(|item| item.name == name);
        if existing.as_ref().is_some_and(|item| item.state != "D") {
            return Err(WcError::Invalid(format!(
                "package '{name}' is already under version control"
            )));
        }
        let root = self.store.root().join(name);
        let apiurl = self
            .store
            .apiurl()?
            .ok_or_else(|| WcError::Invalid("project has no API URL".to_owned()))?;
        let apiurl = Url::parse(&apiurl).map_err(|error| WcError::Invalid(error.to_string()))?;
        let project = self
            .store
            .project()?
            .ok_or_else(|| WcError::Invalid("project has no name".to_owned()))?;
        let package = init_package(&root, &apiurl, &project, name, &CheckoutOptions::default())?;
        if let Some(item) = existing {
            item.state = "A".to_owned();
        } else {
            packages.packages.push(TrackedPackage {
                name: name.to_owned(),
                state: "A".to_owned(),
            });
        }
        set_packages(&self.store, &packages)?;

        let mut added = AddedPackage {
            files: Vec::new(),
            directories: Vec::new(),
        };
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let entry_name = local_entry_name(entry.file_name())?;
            if entry_name == ".osc" || is_excluded(&entry_name, options) {
                continue;
            }
            if entry.path().is_dir() {
                added.directories.push(entry_name);
            } else {
                validate_local_name(&entry_name)?;
                if !entry.path().try_exists()? {
                    return Err(WcError::Invalid(format!(
                        "error: file '{entry_name}' does not exist"
                    )));
                }
                added.files.push(entry_name);
            }
        }
        if !added.files.is_empty() {
            package.store.set_to_be_added(Some(&added.files))?;
        }
        Ok(added)
    }

    /// Applies project tracking to a package that was removed outside of osc.
    ///
    /// Returns `false` if that package was not tracked or remains present.
    ///
    /// # Errors
    ///
    /// Returns an error if tracking cannot be read or updated.
    pub fn remove_missing_package(&self, name: &str) -> Result<bool, WcError> {
        validate_local_name(name)?;
        if self.store.root().join(name).try_exists()? {
            return Ok(false);
        }
        let mut packages = self.tracked_packages()?;
        let Some(index) = packages.packages.iter().position(|item| item.name == name) else {
            return Ok(false);
        };
        if packages.packages[index].state == "A" {
            packages.packages.remove(index);
        } else {
            packages.packages[index].state = "D".to_owned();
        }
        set_packages(&self.store, &packages)?;
        Ok(true)
    }

    /// Schedules deletion of a checked-out package, preserving its local modifications.
    ///
    /// Forced removal of a package that was never committed also removes its directory.
    ///
    /// # Errors
    ///
    /// Returns an error if either working copy cannot be inspected or changed.
    pub fn remove_package(
        &self,
        package: &PackageWc,
        options: &GeneralOptions,
        mode: ChangeMode,
    ) -> Result<RemovePackage, WcError> {
        let root = package.store.root();
        if root.parent() != Some(self.store.root()) {
            return Err(WcError::Invalid(
                "package is not in this project working copy".to_owned(),
            ));
        }
        let name = package
            .store
            .package()?
            .ok_or_else(|| WcError::Invalid("package has no name".to_owned()))?;
        let mut packages = self.tracked_packages()?;
        let Some(index) = packages.packages.iter().position(|item| item.name == name) else {
            return Ok(RemovePackage::Untracked);
        };
        match packages.packages[index].state.as_str() {
            "A" if mode == ChangeMode::Normal => return Ok(RemovePackage::Modified),
            "A" => {
                fs::remove_dir_all(root)?;
                packages.packages.remove(index);
                set_packages(&self.store, &packages)?;
                return Ok(RemovePackage::Discarded);
            }
            " " | "D" => {}
            _ => return Ok(RemovePackage::Unsupported),
        }

        let mut state = PackageState::load(&package.store)?;
        let entries = state.index();
        let mut selected = Vec::new();
        for (name, _) in &state.files {
            let status = entries[name.as_str()].status(&package.store, name, options)?;
            if is_package_removal_protected(status) {
                if mode == ChangeMode::Normal {
                    return Ok(RemovePackage::Modified);
                }
            } else {
                selected.push((name.clone(), status));
            }
        }
        for entry in fs::read_dir(root)? {
            let entry_name = local_entry_name(entry?.file_name())?;
            if entry_name == ".osc"
                || is_excluded(&entry_name, options)
                || entries
                    .get(entry_name.as_str())
                    .is_some_and(|entry| entry.metadata.is_some())
            {
                continue;
            }
            let status = entries
                .get(entry_name.as_str())
                .copied()
                .unwrap_or_default()
                .status(&package.store, &entry_name, options)?;
            if is_package_removal_protected(status) {
                if mode == ChangeMode::Normal {
                    return Ok(RemovePackage::Modified);
                }
            } else {
                selected.push((entry_name, status));
            }
        }
        let mut removed = Vec::new();
        for (name, status) in selected {
            remove_local_file(&root.join(&name))?;
            if status != FileState::Deleted {
                state.deleted.push(name.clone());
            }
            removed.push(name);
        }
        package.store.set_to_be_deleted(nonempty(&state.deleted))?;
        packages.packages[index].state = "D".to_owned();
        set_packages(&self.store, &packages)?;
        Ok(RemovePackage::Scheduled(removed))
    }
}

fn is_package_removal_protected(state: FileState) -> bool {
    matches!(
        state,
        FileState::Modified | FileState::Conflict | FileState::Added | FileState::Unversioned
    )
}

fn remove_name(names: &mut Vec<String>, name: &str) -> bool {
    if let Some(index) = names.iter().position(|item| item == name) {
        names.remove(index);
        return true;
    }
    false
}

fn nonempty(names: &[String]) -> Option<&[String]> {
    (!names.is_empty()).then_some(names)
}

fn remove_local_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}
